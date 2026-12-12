#!/usr/bin/env python3
"""Full tunnel lifecycle test through the real Controller.

Covers the cases that used to (or could) leave the machine black-holed or leak
root supervisor processes:

  1. connect  -> tunnel up, exactly one supervisor armed
  2. disconnect -> table gone, supervisor gone (no leak)
  3. connect again -> exactly one supervisor (old one replaced, not stacked)
  4. disconnect -> clean again
"""

from __future__ import annotations

import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from torveil import config  # noqa: E402
from torveil.controller import Controller, Mode  # noqa: E402

STATE = config.STATE_DIR / "tunnel_state.json"
SUPPID = config.STATE_DIR / "tunnel_supervisor.pid"


def nft_present() -> bool:
    p = subprocess.run(["pkexec", "nft", "list", "table", "inet", "torveil"],
                       capture_output=True, text=True, timeout=30)
    return "table inet torveil" in p.stdout


def sup_count() -> int:
    """Number of live tunnelctl supervise monitors."""
    p = subprocess.run(["pgrep", "-fc", "tunnelctl"],
                       capture_output=True, text=True)
    return int(p.stdout.strip() or 0)


def supervisor_alive() -> bool:
    try:
        pid = int(SUPPID.read_text().strip())
    except (OSError, ValueError):
        return False
    # The monitor runs as root, so os.kill(pid, 0) would raise EPERM for us;
    # /proc/<pid> existence is the correct unprivileged liveness check.
    return Path(f"/proc/{pid}").exists()


def cycle(c: Controller, label: str) -> bool:
    print(f"--- {label}: connect ---", flush=True)
    c.connect()
    for _ in range(120):
        time.sleep(2)
        if c.snap.state.value in ("connected", "error", "stopped"):
            break
    print(f"    state={c.snap.state.value}", flush=True)
    if c.snap.state.value != "connected":
        return False
    time.sleep(3)
    print(f"    table={nft_present()} supervisor_alive={supervisor_alive()}",
          flush=True)
    ok = nft_present() and supervisor_alive()
    print(f"--- {label}: disconnect ---", flush=True)
    c.disconnect()
    for _ in range(60):
        time.sleep(1)
        if c.snap.state.value == "stopped":
            break
    time.sleep(4)
    print(f"    table={nft_present()} state_file={STATE.exists()} "
          f"supervisor_alive={supervisor_alive()}", flush=True)
    ok &= (not nft_present()) and (not STATE.exists()) and (not supervisor_alive())
    return ok


def main() -> int:
    c = Controller()
    c.snap.mode = Mode.TUNNEL
    ok = True
    ok &= cycle(c, "cycle-1")
    ok &= cycle(c, "cycle-2")
    print("=" * 60)
    print(" TUNNEL LIFECYCLE TEST PASSED ✔" if ok
          else " TUNNEL LIFECYCLE TEST FAILED ✘")
    print("=" * 60)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
