"""Full-tunnel mode built like Arman VPN: a TUN device + userspace netstack.

Why this exists
---------------
TorVeil's first full tunnel used nftables ``redirect`` rules.  That is a *TCP
proxy*: it cannot express fake-IP DNS, it cannot carry the traffic of programs
that pin their own resolver, and its IPv6 handling has to be hand-rolled.

Arman VPN (which the whole system works with) does something fundamentally
stronger, and this module reproduces it:

* it opens a **real TUN device** (``arman-vpn``) with a **userspace TCP/IP
  stack** — SagerNet's ``sing-tun`` / ``gvisor`` netstack, the same library
  ``sing-box`` uses (see the upstream repo: ``core/go.mod`` requires
  ``github.com/sagernet/sing-tun`` and ``github.com/sagernet/gvisor``),
* it captures **every** process with **policy routing** (``ip rule`` →
  its own route table), not with nftables,
* and it resolves names with **fake-IP DNS**: the app sees a fake address
  (``198.18.x.x``) and the *real* name is resolved at the far end of the
  tunnel.  Arman's live state proves it: ``getent ahosts
  integrate.api.nvidia.com`` returns ``198.18.0.20``.

TorVeil drives the same engine — the vendored ``sing-box`` binary — with a TUN
inbound whose only outbound is a **SOCKS5 dial to TorVeil's own userspace Tor**
(``127.0.0.1:9050``).  So DNS and TCP both leave through Tor, and every program
on the machine is captured by the tun, exactly like Arman.

Coexistence
-----------
Arman uses route table 2026 and rule priority 9100.  TorVeil uses table **2027**
and rule priority **8000** (lower = checked first) so that, while TorVeil's
tunnel is up, it takes effect; when it stops its rules are removed and Arman's
routing resumes untouched.  As always, run one VPN at a time for a clean
measurement.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path
from typing import Optional

from . import config

# Our own route table / rule priority (Arman: 2026 / 9100).  A lower rule
# priority wins, so TorVeil's tunnel takes precedence while it is active.
ROUTE_TABLE = 2027
RULE_INDEX = 8000

# Fake address range handed to apps for A/AAAA lookups.  Deliberately *outside*
# Arman's 198.18.0.0/30 and outside RFC1918, but inside 198.18.0.0/15 (the
# benchmarking range reserved for exactly this).
FAKEIP_V4 = "198.19.0.0/15"

# The TUN interface's own addresses.
TUN_V4 = "198.18.0.2/30"
TUN_V6 = "fdfe:dcba:9876::3/126"

INTERFACE_NAME = "torveil0"


def binary() -> Optional[str]:
    """Path to the vendored sing-box, or one on PATH."""
    vendored = config.PROJECT_ROOT / "vendor" / "sing-box" / "sing-box"
    if vendored.exists() and os.access(vendored, os.X_OK):
        return str(vendored)
    found = shutil.which("sing-box")
    return found


def available() -> bool:
    return binary() is not None


def config_path() -> Path:
    return config.STATE_DIR / "sing-box.json"


def log_path() -> Path:
    return config.LOG_DIR / "sing-box.log"


def _host_has_ipv6() -> bool:
    """True if this host has a real (global-scope) IPv6 address.

    Mirrors Arman VPN, which enables strict-route **only** when it is also
    blocking IPv6 (``StrictRoute = cfg.BlockIPv6``).  On an IPv6-less link a
    strict route is pointless and, worse, can black-hole traffic; on an
    IPv6-capable link we keep it so nothing escapes outside the TUN.

    We must look at the *address table*, not a UDP ``connect()``: a UDP
    connect never needs a route and would always "succeed".
    """
    try:
        # /proc/net/if_inet6: "addr ifindex plen scope flags dev".  Count only
        # real global unicast (2000::/3, i.e. first hex digit 2 or 3) with a
        # global scope.  That ignores link-local (fe80::), loopback, and the
        # ULA / internal addresses another VPN's TUN (e.g. Arman's fdfe::) may
        # hold, which are not internet-routable.
        for line in Path("/proc/net/if_inet6").read_text().splitlines():
            parts = line.split()
            if len(parts) < 4 or parts[3] != "00":
                continue
            if parts[0][:1] in ("2", "3"):
                return True
    except (OSError, ValueError):
        pass
    return False


def build_config(socks_port: Optional[int] = None,
                 socks_host: str = config.SOCKS_HOST,
                 dns_port: Optional[int] = None) -> dict:
    """The sing-box config: TUN in → SOCKS5 (Tor) out, fake-IP DNS.

    ``dns_port`` is Tor's DNSPort; when it is known we also use it as the
    fallback resolver (UDP through the TUN's own loopback).  Otherwise DNS is
    resolved with DoH over the Tor SOCKS outbound.

    IPv6 handling matches Arman VPN (and avoids a real intermittent source of
    errors): only **A** records get a fake address.  AAAA is answered with an
    empty/reject reply, so a client that would otherwise try IPv6 first (any
    Node.js app — Chromium/Electron, ``autoSelectFamily`` is on by default —
    or a happy-eyeballs browser) is pushed straight to IPv4 and is then carried
    by Tor.  Previously we faked *both* A and AAAA, which handed apps a fake
    IPv6 address that could never traverse Tor's IPv4-only SOCKS port — the
    request would hang or error before falling back.  This is the "random
    قطعی" inside the tunnel.
    """
    socks_port = socks_port or config.SOCKS_PORT
    strict_route = _host_has_ipv6()

    if dns_port:
        tor_dns = {"type": "udp", "tag": "dns-tor",
                   "server": "127.0.0.1", "server_port": int(dns_port),
                   "detour": "direct"}
    else:
        tor_dns = {"type": "https", "tag": "dns-tor",
                   "server": "1.1.1.1",
                   "detour": "tor"}

    return {
        "log": {"level": "info", "timestamp": True,
                "output": str(log_path())},
        "dns": {
            "servers": [
                {"type": "fakeip", "tag": "fakeip",
                 "inet4_range": FAKEIP_V4},
                tor_dns,
            ],
            "rules": [
                # AAAA is answered empty: we hand out no fake IPv6 because
                # Tor's SOCKS5 carries TCP over IPv4 only.  This stops clients
                # that prefer IPv6 (Node happy-eyeballs) from stalling on a
                # dead IPv6 path before falling back.  (Arman does the same:
                # its FakeDNS returns A only.)
                {"query_type": ["AAAA"], "action": "reject"},
                # Every A gets a fake address; the real name is resolved at
                # Tor's exit (or by Tor's own DNSPort), never locally.
                {"query_type": ["A"], "server": "fakeip"},
                # Everything else (TXT, MX, …) goes to Tor.
                {"server": "dns-tor"},
            ],
            "final": "dns-tor",
        },
        "inbounds": [
            {
                "type": "tun",
                "tag": "tun-in",
                "interface_name": INTERFACE_NAME,
                # The TUN owns this address; apps see the fakeip range.
                # IPv4 only — see the AAAA note above (no fake IPv6 exists).
                "address": [TUN_V4],
                "mtu": 1500,
                "auto_route": True,
                # Strict only when IPv6 is actually present (Arman parity):
                # otherwise it is a no-op that can black-hole traffic.
                "strict_route": strict_route,
                "stack": "gvisor",
                # Coexist with Arman: our own table and rule priority.
                "iproute2_table_index": ROUTE_TABLE,
                "iproute2_rule_index": RULE_INDEX,
            }
        ],
        "outbounds": [
            {
                "type": "socks",
                "tag": "tor",
                "server": socks_host,
                "server_port": int(socks_port),
                "version": "5",
                # Tor's SOCKS5 is TCP-only; sing-box refuses to build a UDP
                # tunnel to it, so UDP then fails closed instead of leaking.
                "network": "tcp",
            },
            {"type": "direct", "tag": "direct"},
        ],
        "route": {
            "rules": [
                {"action": "sniff"},
                # Tor's own upstream connections to the Tor network must NOT be
                # captured by our own TUN (that would loop).  Send the Tor
                # process straight out the physical interface.
                {"process_name": ["tor"], "action": "route",
                 "outbound": "direct"},
                {"protocol": "dns", "action": "hijack-dns"},
                # Reach the local network directly — but list the RFC1918
                # ranges *explicitly* rather than using ip_is_private, because
                # ip_is_private also covers 198.18.0.0/15, which is where our
                # fake-IP answers live; routing those direct would break every
                # name lookup.
                {"ip_cidr": ["10.0.0.0/8", "172.16.0.0/12",
                              "192.168.0.0/16", "169.254.0.0/16",
                              "224.0.0.0/4", "255.255.255.255/32"],
                 "action": "route", "outbound": "direct"},
            ],
            "final": "tor",
            "auto_detect_interface": True,
            "default_domain_resolver": "dns-tor",
            # Needed for the process_name rule above to match reliably.
            "find_process": True,
        },
    }


def write_config(**kw) -> Path:
    config.ensure_dirs()
    cfg = build_config(**kw)
    path = config_path()
    tmp = path.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(cfg, indent=2) + "\n")
    os.replace(tmp, path)
    return path


class TunMode:
    """Unprivileged façade over the privileged sing-box lifecycle."""

    def __init__(self, socks_port: Optional[int] = None,
                 dns_port: Optional[int] = None,
                 socks_host: str = config.SOCKS_HOST):
        self.socks_port = socks_port or config.SOCKS_PORT
        self.dns_port = dns_port
        self.socks_host = socks_host

    # -- availability -------------------------------------------------------
    def supported(self) -> bool:
        return available()

    def check_config(self) -> tuple[bool, str]:
        """Validate the generated config with ``sing-box check`` (no root)."""
        exe = binary()
        if not exe:
            return False, "sing-box is not installed"
        path = write_config(socks_port=self.socks_port,
                            socks_host=self.socks_host,
                            dns_port=self.dns_port)
        p = subprocess.run([exe, "check", "-c", str(path)],
                           capture_output=True, text=True)
        if p.returncode == 0:
            return True, "config ok"
        return False, (p.stderr or p.stdout or "sing-box check failed").strip()

    # -- lifecycle (through the root helper) --------------------------------
    def start(self) -> tuple[bool, str]:
        exe = binary()
        if not exe:
            return False, ("sing-box is not installed — run install.sh, or "
                           "keep the existing firewall tunnel.")
        path = write_config(socks_port=self.socks_port,
                            socks_host=self.socks_host,
                            dns_port=self.dns_port)
        from . import helperd
        if helperd.running(str(config.STATE_DIR)):
            ok, reply = helperd.call("tun_start", timeout=60,
                                     binary=exe, config=str(path),
                                     interface=INTERFACE_NAME,
                                     route_table=ROUTE_TABLE,
                                     rule_index=RULE_INDEX)
            if ok and reply.get("ok"):
                return True, "Full tunnel up (TUN through Tor)."
            if ok:
                return False, reply.get("error", "tun start failed")
        # No helper: fall back to a one-shot pkexec.
        return self._start_elevated(exe, path)

    def stop(self) -> tuple[bool, str]:
        from . import helperd
        if helperd.running(str(config.STATE_DIR)):
            ok, reply = helperd.call("tun_stop", timeout=30)
            if ok and reply.get("ok"):
                return True, "Full tunnel down."
        return self._stop_elevated()

    def status(self) -> bool:
        from . import helperd
        if helperd.running(str(config.STATE_DIR)):
            ok, reply = helperd.call("tun_status", timeout=10)
            if ok:
                return bool(reply.get("active"))
        # Fall back to looking for the interface without root.
        return Path(f"/sys/class/net/{INTERFACE_NAME}").exists()

    # -- interface parity with TunnelManager (the controller treats both the
    #    same way) ---------------------------------------------------------
    def watch(self, tor_manager, on_lost=None, interval=2.0):
        """sing-box exits on its own if Tor dies, so nothing to do here.

        Provided only so the controller can drive either backend uniformly.
        """
        self._on_lost = on_lost

    def stop_watch(self):
        return None

    # -- elevated fallback ---------------------------------------------------
    def _elevated_code(self) -> str:
        return ("import sys; sys.path.insert(0, %r); "
                "from torveil.tunmode import cli; sys.exit(cli(sys.argv[1:]))"
                % str(config.PROJECT_ROOT))

    def _start_elevated(self, exe: str, path: Path) -> tuple[bool, str]:
        import sys
        from . import polkit
        code = self._elevated_code()
        args = [sys.executable, "-c", code, "start",
                "--binary", exe, "--config", str(path),
                "--state-dir", str(config.STATE_DIR),
                "--interface", INTERFACE_NAME,
                "--route-table", str(ROUTE_TABLE),
                "--rule-index", str(RULE_INDEX)]
        granted, msg = polkit.request_admin(args, timeout=300,
                                            action_id=polkit.ACTION_ID)
        if not granted:
            return False, msg
        return True, "Full tunnel up (TUN through Tor)."

    def _stop_elevated(self) -> tuple[bool, str]:
        import sys
        from . import polkit
        if not Path(f"/sys/class/net/{INTERFACE_NAME}").exists():
            return True, "Full tunnel already down."
        code = self._elevated_code()
        args = [sys.executable, "-c", code, "stop",
                "--state-dir", str(config.STATE_DIR),
                "--interface", INTERFACE_NAME]
        granted, msg = polkit.request_admin(args, timeout=120,
                                            action_id=polkit.ACTION_ID)
        if not granted:
            return False, msg
        return True, "Full tunnel down."


# --- privileged worker (invoked by helperd or pkexec; never imported early) --

PID_NAME = "sing-box.pid"


def run_state_path(state_dir: str | Path | None = None) -> Path:
    base = Path(state_dir) if state_dir else config.STATE_DIR
    return base / PID_NAME


def _spawn(binary_path: str, cfg: Path, state_dir: Path, interface: str):
    """Start sing-box detached; return (pid, error).

    Wrapped in a tiny watcher so that if the TorVeil app dies (crash, SIGKILL,
    logout) sing-box is terminated too and the TUN device, its routes and the
    policy rules all disappear with it — the machine can never be left
    black-holed.  The helper daemon normally stops us cleanly; this is the
    belt-and-braces path.
    """
    app_pid = os.environ.get("TORVEIL_APP_PID", "0")
    watcher = (
        "import os, signal, subprocess, sys, threading, time\n"
        "ppid = int(os.environ.get('TORVEIL_APP_PID', '0') or 0)\n"
        "child = subprocess.Popen(sys.argv[1:])\n"
        "def _fwd(signum, frame):\n"
        "    try:\n"
        "        child.terminate()\n"
        "    except Exception:\n"
        "        pass\n"
        "for _s in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):\n"
        "    try:\n"
        "        signal.signal(_s, _fwd)\n"
        "    except Exception:\n"
        "        pass\n"
        "def _watch():\n"
        "    while child.poll() is None:\n"
        "        time.sleep(1)\n"
        "        if ppid and not os.path.exists('/proc/%d' % ppid):\n"
        "            try: child.terminate()\n"
        "            except Exception: pass\n"
        "            time.sleep(3)\n"
        "            try: child.kill()\n"
        "            except Exception: pass\n"
        "            return\n"
        "threading.Thread(target=_watch, daemon=True).start()\n"
        "sys.exit(child.wait())\n"
    )
    log = open(config.LOG_DIR / "sing-box.log", "ab", buffering=0)
    cmd = [binary_path, "run", "-c", str(cfg)]
    if app_pid and app_pid != "0":
        cmd = [os.sys.executable, "-c", watcher, *cmd]
    env = dict(os.environ)
    env["TORVEIL_APP_PID"] = app_pid
    try:
        proc = subprocess.Popen(
            cmd, stdout=log, stderr=log, stdin=subprocess.DEVNULL,
            start_new_session=True, env=env,
        )
    except OSError as e:
        return 0, str(e)
    try:
        run_state_path(state_dir).write_text(str(proc.pid))
    except OSError:
        pass
    return proc.pid, ""


def start_privileged(binary_path: str, cfg: str, state_dir: str,
                     interface: str = INTERFACE_NAME) -> int:
    """Run ``sing-box run`` as root (already elevated).  Blocks until exit."""
    import signal
    import time

    if os.geteuid() != 0:
        print("tunmode start requires root", file=os.sys.stderr)
        return 1
    state = Path(state_dir)
    state.mkdir(parents=True, exist_ok=True)
    cfg_path = Path(cfg)
    if not cfg_path.exists():
        print(f"config not found: {cfg}", file=os.sys.stderr)
        return 2

    # Make sure no stale instance is holding the interface.
    _kill_existing(state)

    pid, err = _spawn(binary_path, cfg_path, state, interface)
    if not pid:
        print(f"could not start sing-box: {err}", file=os.sys.stderr)
        return 3

    # Wait for the interface to appear, so the caller can rely on it.
    for _ in range(80):
        if Path(f"/sys/class/net/{interface}").exists():
            print("tun up")
            return 0
        if not Path(f"/proc/{pid}").exists():
            break
        time.sleep(0.25)
    # It may still be starting; a missing interface after 20 s is a failure.
    _kill_existing(state)
    print("sing-box did not bring the interface up", file=os.sys.stderr)
    return 4


def stop_privileged(state_dir: str, interface: str = INTERFACE_NAME) -> int:
    if os.geteuid() != 0:
        print("tunmode stop requires root", file=os.sys.stderr)
        return 1
    _kill_existing(Path(state_dir))
    # Any orphaned interface/rules are removed with the process; belt and
    # braces in case it was started by an older build.
    _cleanup_rules()
    print("tun down")
    return 0


def _kill_existing(state: Path) -> None:
    import signal
    import time
    pf = run_state_path(state)
    pid = 0
    try:
        pid = int(pf.read_text().strip())
    except (OSError, ValueError):
        pid = 0
    if pid > 1:
        try:
            os.kill(pid, signal.SIGTERM)
        except OSError:
            pass
        for _ in range(30):
            if not Path(f"/proc/{pid}").exists():
                break
            time.sleep(0.1)
        try:
            os.kill(pid, signal.SIGKILL)
        except OSError:
            pass
    try:
        pf.unlink()
    except OSError:
        pass


def _cleanup_rules(rule_index: int = RULE_INDEX,
                   table: int = ROUTE_TABLE) -> None:
    """Remove any leftover ip rules for *our* table/priority only."""
    try:
        p = subprocess.run(["ip", "rule", "list"], capture_output=True,
                           text=True)
        for line in p.stdout.splitlines():
            parts = line.split(":")
            if len(parts) < 2:
                continue
            prio = parts[0].strip()
            if prio == str(rule_index) and f"lookup {table}" in line:
                subprocess.run(["ip", "rule", "del", "priority", prio],
                               capture_output=True)
    except OSError:
        pass


def cli(argv=None) -> int:
    import argparse
    ap = argparse.ArgumentParser(prog="torveil.tunmode")
    sub = ap.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("start")
    s.add_argument("--binary", required=True)
    s.add_argument("--config", required=True)
    s.add_argument("--state-dir", required=True)
    s.add_argument("--interface", default=INTERFACE_NAME)
    s.add_argument("--route-table", type=int, default=ROUTE_TABLE)
    s.add_argument("--rule-index", type=int, default=RULE_INDEX)

    st = sub.add_parser("stop")
    st.add_argument("--state-dir", required=True)
    st.add_argument("--interface", default=INTERFACE_NAME)

    args = ap.parse_args(argv)
    if args.cmd == "start":
        return start_privileged(args.binary, args.config, args.state_dir,
                                args.interface)
    return stop_privileged(args.state_dir, args.interface)


if __name__ == "__main__":
    import sys
    sys.exit(cli())
