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

from . import config, nftrules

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
        return nftrules.build_rules(
            trans_port=self.trans_port,
            dns_port=self.dns_port,
            cgroup=self.cgroup(),
            virtual_net=self.virtual_net,
            uid=os.getuid(),
            kill_switch=self.kill_switch,
        )

    # -- apply / revert -----------------------------------------------------
    def apply(self) -> tuple[bool, str]:
        config.ensure_dirs()
        if self.backend() != "nft":
            return False, "nftables (nft) is required for tunnel mode."
        if os.geteuid() != 0:
            return self._elevated("apply")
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

        try:
            p = subprocess.run(["pkexec", *args], capture_output=True,
                               text=True, timeout=300)
        except (OSError, subprocess.SubprocessError) as e:
            return False, f"pkexec failed: {e}"
        if p.returncode == 0:
            if action == "apply":
                self._write_state()
            return True, f"tunnel {action} ok (via pkexec)."
        err = (p.stderr or p.stdout or "").strip()
        if p.returncode in (126, 127):
            return False, ("Administrator authentication was cancelled — "
                           "the tunnel was not enabled.")
        return False, (err or "Authentication cancelled or failed.")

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
        """Revert the tunnel if the Tor process goes away."""
        self._stop.clear()

        def _loop():
            while not self._stop.wait(interval):
                if not tor_manager.is_running():
                    self.revert()
                    if on_lost:
                        on_lost()
                    break

        self._watchdog = threading.Thread(target=_loop, daemon=True)
        self._watchdog.start()

    def stop_watch(self):
        self._stop.set()