"""Full-system transparent tunnel mode (requires root).

This is the "route the whole OS through Tor" mode.  It rewrites the firewall
(nftables) so *every* process on the machine — even ones that ignore proxy
settings — has its TCP and DNS forced through the userspace Tor client.

The actual packet filter lives in :mod:`torveil.nftrules` (one source of truth
shared with the privileged helper).  This module owns the *policy*: deciding
the ports, finding Tor's cgroup, escalating, recording state, and the
fail-safe watchdog.

Why cgroup v2, not uid
----------------------
The classic troll ruleset exempts Tor's traffic by **uid** (``--uid-owner`` /
``meta skuid``).  That only works when Tor runs as a *separate* user
(``debian-tor``).  In TorVeil, Tor runs in **userspace as you**.  Exempting
your uid would exempt *all* your traffic and silently break the tunnel.

So the loop-prevention here matches Tor's own sockets via their **cgroup v2**
membership instead.  Tor is launched inside a dedicated systemd scope
(``torveil-tor.scope``); we read that scope's real cgroup path from
``/proc/<pid>/cgroup`` and emit a ``socket cgroupv2 level N "..."`` rule.  Only
Tor's sockets match, regardless of uid.

Safety
------
* Rules live in their own table (``inet torveil``) and are applied atomically
  with ``nft -f``.
* A watchdog reverts the table the instant Tor exits.
* A state file lets cleanup run after a crash.
* Nothing is applied until the user explicitly enables Full-tunnel and
  authenticates via ``pkexec``.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import threading
import time
from pathlib import Path
from typing import Optional

from . import config, nftrules, polkit

TABLE = nftrules.TABLE
STATE_FILE = config.STATE_DIR / "tunnel_state.json"
RULES_FILE = config.STATE_DIR / "tunnel.nft"
SCOPE_NAME = "torveil-tor.scope"


def _have(cmd: str) -> bool:
    return shutil.which(cmd) is not None


def cgroup_path_for_pid(pid: int) -> str:
    """Return the cgroup v2 path (absolute, no leading slash) for *pid*."""
    try:
        txt = Path(f"/proc/{pid}/cgroup").read_text().strip()
        # format: "0::/user.slice/.../scope"
        for line in txt.splitlines():
            if line.startswith("0::"):
                return line[3:].lstrip("/")
    except OSError:
        pass
    return ""


class TunnelManager:
    """Applies / reverts the transparent Tor firewall."""

    def __init__(self, trans_port: int = config.TRANS_PORT,
                 dns_port: Optional[int] = None,
                 tor_pid: Optional[int] = None,
                 virtual_net: str = config.VIRTUAL_NET,
                 kill_switch: bool = False):
        self.trans_port = trans_port
        self.dns_port = dns_port or config.DNS_PORT_PREFERRED
        self.tor_pid = tor_pid
        self.virtual_net = virtual_net
        self.kill_switch = kill_switch
        self._watchdog: Optional[threading.Thread] = None
        self._stop = threading.Event()

    # -- availability -------------------------------------------------------
    @staticmethod
    def backend() -> str:
        if _have("nft"):
            return "nft"
        if _have("iptables"):
            return "iptables"
        return "none"

    @staticmethod
    def can_elevate() -> bool:
        return _have("pkexec") or _have("sudo")

    # -- rule generation ----------------------------------------------------
    def cgroup(self) -> str:
        return cgroup_path_for_pid(self.tor_pid) if self.tor_pid else ""

    def rules(self) -> str:
        """Build the tunnel ruleset — but refuse an unsafe fallback.

        The loop-prevention rule must match *Tor's own sockets* by cgroup.  If
        Tor is not in its own cgroup we would have to fall back to exempting a
        whole **uid**, which for a same-user daemon means exempting *all* of
        the user's traffic — i.e. the tunnel would silently leak everything.
        So we never emit that; the caller gets an honest error instead.
        """
        cg = self.cgroup()
        if not cg:
            raise RuntimeError(
                "Tor is not running inside its own cgroup, so the tunnel cannot "
                "be applied safely (loop prevention would fail). Try again.")
        return nftrules.build_rules(
            trans_port=self.trans_port,
            dns_port=self.dns_port,
            cgroup=cg,
            virtual_net=self.virtual_net,
            kill_switch=self.kill_switch,
        )

    # -- apply / revert -----------------------------------------------------
    def apply(self) -> tuple[bool, str]:
        config.ensure_dirs()
        if self.backend() != "nft":
            return False, "nftables (nft) is required for tunnel mode."
        if not self.cgroup():
            # Fail closed: see rules().  Never apply a leaking fallback.
            return False, ("Tor is not isolated in its own cgroup; refusing to "
                           "apply the tunnel because it would not protect you.")
        if os.geteuid() != 0:
            return self._elevated_supervise()
        try:
            rules = self.rules()
            RULES_FILE.write_text(rules)
            subprocess.run(["nft", "delete", "table", "inet", TABLE],
                           capture_output=True)
            p = subprocess.run(["nft", "-f", str(RULES_FILE)],
                               capture_output=True, text=True)
            if p.returncode != 0:
                # Never leave a half-applied table behind.
                subprocess.run(["nft", "delete", "table", "inet", TABLE],
                               capture_output=True)
                return False, f"nft rejected the ruleset: {p.stderr.strip()}"
            self._write_state()
            return True, "Transparent tunnel applied."
        except OSError as e:
            return False, f"apply failed: {e}"

    def revert(self) -> tuple[bool, str]:
        if self.backend() == "none":
            return False, "No firewall backend available."
        # Preferred path: the launch-time root helper tears it down instantly
        # with the authorisation the user already gave (no second prompt).
        from . import helperd
        if helperd.running(str(config.STATE_DIR)):
            ok, reply = helperd.call("tunnel_revert", timeout=30)
            if ok and reply.get("ok"):
                return True, "Transparent tunnel reverted."
        # Fast, password-free path: tell the armed root supervisor to
        # stand down.  It deletes the table within ~1 s and needs no auth, so a
        # normal Disconnect never depends on the polkit cache being warm.
        self.signal_stop()
        # Give it a moment; if that worked we are already clean.
        if not STATE_FILE.exists() or os.geteuid() != 0:
            waited = 0.0
            while STATE_FILE.exists() and waited < 5.0:
                time.sleep(0.2)
                waited += 0.2
        if not STATE_FILE.exists():
            return True, "Transparent tunnel reverted."
        # Supervisor did not clean up (e.g. it was killed): fall back to an
        # elevated revert.
        if os.geteuid() != 0:
            return self._elevated("revert")
        try:
            subprocess.run(["nft", "delete", "table", "inet", TABLE],
                           capture_output=True)
            try:
                STATE_FILE.unlink()
            except OSError:
                pass
            return True, "Transparent tunnel reverted."
        except OSError as e:
            return False, f"revert failed: {e}"

    @staticmethod
    def signal_stop() -> None:
        """Password-free: ask the root supervisor to tear the tunnel down."""
        try:
            (config.STATE_DIR / "tunnel_stop").write_text("1")
        except OSError:
            pass

    def _write_state(self):
        try:
            STATE_FILE.write_text(json.dumps({
                "backend": "nft",
                "tor_pid": self.tor_pid,
                "tor_cgroup": self.cgroup(),
                "trans_port": self.trans_port,
                "dns_port": self.dns_port,
                "virtual_net": self.virtual_net,
                "kill_switch": self.kill_switch,
                "applied_at": time.time(),
            }, indent=2))
        except OSError:
            pass

    def _elevated(self, action: str) -> tuple[bool, str]:
        """Re-run apply/revert through pkexec (graphical auth prompt)."""
        import sys

        if not _have("pkexec"):
            return False, ("Full-tunnel mode needs administrator rights, and "
                           "pkexec is unavailable. Run TorVeil via sudo instead.")
        # pkexec scrubs the environment, so PYTHONPATH is gone by the time the
        # helper starts.  Bake the repo root into the -c snippet instead.
        root = str(config.PROJECT_ROOT)
        code = (
            "import sys; sys.path.insert(0, %r); "
            "from torveil.tunnelctl import main; sys.exit(main(sys.argv[1:]))"
            % root
        )
        args = [sys.executable, "-c", code, action]
        if action == "apply":
            args += ["--trans", str(self.trans_port),
                     "--dns", str(self.dns_port),
                     "--virtual-net", self.virtual_net,
                     "--uid", str(os.getuid()),
                     "--state-dir", str(config.STATE_DIR)]
            cg = self.cgroup()
            if cg:
                args += ["--cgroup", cg]
            if self.kill_switch:
                args += ["--kill-switch"]
        else:  # revert — must be told which state file to delete
            args += ["--uid", str(os.getuid()),
                     "--state-dir", str(config.STATE_DIR)]

        r = polkit.request_admin([*args], timeout=300)
        granted, msg = r
        if not granted:
            return False, msg
        if action == "apply":
            self._write_state()
        return True, f"tunnel {action} ok (as administrator)."

    def _elevated_supervise(self) -> tuple[bool, str]:
        """Apply the rules *and* arm a root monitor, escalating only if needed.

        Preferred path: the long-lived root helper started at app launch (one
        password for the whole session — see :mod:`torveil.helperd`).  If it
        is not running we fall back to a one-shot ``pkexec`` that applies the
        rules and arms a detached monitor.
        """
        import sys

        if not self.cgroup():
            return False, ("Tor is not isolated in its own cgroup; refusing to "
                           "apply the tunnel because it would not protect you.")

        # 1. Reuse the launch-time authorisation if the helper is up.
        from . import helperd
        ok, reply = helperd.call(
            "tunnel_apply",
            trans=self.trans_port, dns=self.dns_port,
            cgroup=self.cgroup(), virtual_net=self.virtual_net,
            kill_switch=self.kill_switch,
            app_pid=os.getpid(), tor_pid=self.tor_pid or 0)
        if ok and reply.get("ok"):
            self._write_state()
            return True, "tunnel applied (via administrator helper)."
        # A reachable helper that *refused* is authoritative: report it.
        if ok and reply.get("error"):
            return False, f"tunnel apply failed: {reply['error']}"

        # 2. No helper: one-shot pkexec that supervises and detaches.
        if not _have("pkexec"):
            return self._elevated("apply")
        root = str(config.PROJECT_ROOT)
        code = ("import sys; sys.path.insert(0, %r); "
                "from torveil.tunnelctl import main; sys.exit(main(sys.argv[1:]))"
                % root)
        args = [sys.executable, "-c", code, "supervise",
                "--trans", str(self.trans_port),
                "--dns", str(self.dns_port),
                "--virtual-net", self.virtual_net,
                "--uid", str(os.getuid()),
                "--state-dir", str(config.STATE_DIR),
                "--app-pid", str(os.getpid()),
                "--tor-pid", str(self.tor_pid or 0)]
        cg = self.cgroup()
        if cg:
            args += ["--cgroup", cg]
        if self.kill_switch:
            args += ["--kill-switch"]
        granted, msg = polkit.request_admin(args, timeout=300,
                                            action_id=polkit.ACTION_ID)
        if not granted:
            return False, msg
        self._write_state()
        return True, "tunnel apply ok (as administrator)."

    def is_active(self) -> bool:
        if not STATE_FILE.exists():
            return False
        if os.geteuid() != 0 or not _have("nft"):
            return True
        p = subprocess.run(["nft", "list", "table", "inet", TABLE],
                           capture_output=True, text=True)
        return p.returncode == 0

    # -- fail-safe watchdog -------------------------------------------------
    def watch(self, tor_manager, on_lost=None, interval=2.0):
        """Notify (and best-effort revert) if the Tor process goes away.

        The *authoritative* fail-safe is the detached root supervisor armed at
        apply time (see :meth:`_elevated_supervise`): it reverts the firewall
        even if this whole process dies.  This in-app watchdog is only a fast
        first line of defence, so it must never raise a *new* password prompt —
        if we are not root we simply report and leave the revert to the
        supervisor.
        """
        self._stop.clear()

        def _loop():
            while not self._stop.wait(interval):
                if not tor_manager.is_running():
                    if os.geteuid() == 0:
                        self.revert()
                    # Otherwise: do NOT pop a pkexec dialog from a background
                    # thread.  The detached root supervisor also watches Tor's
                    # pid, so it tears the table down within ~1 s by itself.
                    if on_lost:
                        on_lost()
                    break

        self._watchdog = threading.Thread(target=_loop, daemon=True)
        self._watchdog.start()

    def stop_watch(self):
        self._stop.set()