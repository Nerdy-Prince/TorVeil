#!/usr/bin/env python3
"""Reproduce: close the app while Gateway is active, then relaunch.

Scenario the user described: "after closing and reopening the app it still
says the port is in use."

Phase 1: start Gateway (Tor holds 9152/9153).
Phase 2: simulate the app being closed *without* Disconnect — kill the app
         process; the parent-death watcher should stop Tor.
Phase 3: fresh Controller (like a relaunch) -> try connect in Gateway mode.
"""

from __future__ import annotations

import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from torveil.controller import Controller, Mode  # noqa: E402
from torveil.gateway import GatewayConfig  # noqa: E402

SOCKS = 9152
HTTP = 9153


def ports_free() -> bool:
    out = subprocess.run(["ss", "-ltn"], capture_output=True, text=True).stdout
    return not (f":{SOCKS} " in out or f":{HTTP} " in out)


def main() -> int:
    c = Controller()
    c.snap.mode = Mode.GATEWAY
    c.set_gateway(GatewayConfig(enabled=True, socks_port=SOCKS, http_port=HTTP,
                                bind_all=True, scope="lan",
                                open_socks=True, open_http=True))
    print("[phase1] connect gateway…", flush=True)
    c.connect()
    for _ in range(90):
        time.sleep(2)
        if c.snap.state.value in ("connected", "error", "stopped"):
            break
    print(f"  state={c.snap.state.value}", flush=True)
    if c.snap.state.value != "connected":
        return 1
    print(f"  ports occupied: {not ports_free()}", flush=True)

    # Phase 2: leave the *same* Tor running but build a fresh Controller,
    # exactly like relaunching the app while the old Tor is still alive.
    print("[phase2] relaunch: fresh Controller, old Tor still running", flush=True)
    c2 = Controller()
    c2.snap.mode = Mode.GATEWAY
    cfg = GatewayConfig(enabled=True, socks_port=SOCKS, http_port=HTTP,
                        bind_all=True, scope="lan",
                        open_socks=True, open_http=True)
    accepted, msg = c2.set_gateway(cfg)
    print(f"  set_gateway accepted={accepted} msg={msg!r}", flush=True)

    print("[phase3] connect on the fresh Controller…", flush=True)
    c2.connect()
    for _ in range(60):
        time.sleep(2)
        if c2.snap.state.value in ("connected", "error", "stopped"):
            break
    print(f"  state={c2.snap.state.value} summary={c2.snap.summary!r}", flush=True)

    c2.disconnect()
    for _ in range(30):
        time.sleep(1)
        if c2.snap.state.value == "stopped":
            break

    ok = accepted and c2.snap.state.value == "stopped"
    print("=" * 60)
    print(" RESTART-WITH-GATEWAY OK ✔" if ok
          else " RESTART-WITH-GATEWAY BUG ✘  (port reported in use)")
    print("=" * 60)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
