#!/usr/bin/env python3
"""Long-running tunnel watchdog probe.

Applies the full tunnel through the real Controller, then samples the world
every few seconds for the whole run and prints a timestamped line whenever
something changes.  The goal is to catch the *reason* the tunnel dies.
"""

from __future__ import annotations

import os
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from torveil import verify  # noqa: E402
from torveil.controller import Controller, Mode  # noqa: E402

DURATION = int(os.environ.get("MONITOR_SECONDS", "1500"))
INTERVAL = int(os.environ.get("MONITOR_INTERVAL", "10"))


def nft_present() -> bool:
    try:
        p = subprocess.run(["pkexec", "nft", "list", "table", "inet", "torveil"],
                           capture_output=True, text=True, timeout=20)
        return p.returncode == 0
    except Exception:
        return False


def tor_pids() -> str:
    p = subprocess.run(["pgrep", "-x", "tor"], capture_output=True, text=True)
    return p.stdout.strip().replace("\n", ",") or "-"


def main() -> int:
    log = []
    c = Controller(on_log=log.append)
    c.snap.mode = Mode.TUNNEL
    print("[connect] full tunnel…", flush=True)
    c.connect()
    for _ in range(120):
        time.sleep(2)
        if c.snap.state.value in ("connected", "error", "stopped"):
            break
    print(f"[state] {c.snap.state.value} {c.snap.summary!r}", flush=True)
    if c.snap.state.value != "connected":
        for line in log:
            print("   ", line, flush=True)
        return 1

    start = time.time()
    last = (c.snap.state.value, c.snap.tunnel_active, nft_present(), tor_pids())
    print(f"[{0:5d}s] state={last[0]} tunnel={last[1]} nft={last[2]} tor={last[3]}",
          flush=True)
    while time.time() - start < DURATION:
        time.sleep(INTERVAL)
        el = int(time.time() - start)
        cur = (c.snap.state.value, c.snap.tunnel_active, nft_present(), tor_pids())
        # Also probe real connectivity through the tunnel (cheap, via check API).
        v = verify.check_tunnel(timeout=25)
        row = (cur[0], cur[1], cur[2], cur[3], v.is_tor, v.ip)
        if row != last:
            print(f"[{el:5d}s] CHANGE state={cur[0]} tunnel={cur[1]} "
                  f"nft={cur[2]} tor={cur[3]} is_tor={v.is_tor} ip={v.ip}",
                  flush=True)
            for line in log[-8:]:
                print("        log:", line, flush=True)
            log.clear()
            last = row
        else:
            print(f"[{el:5d}s] ok is_tor={v.is_tor} ip={v.ip}", flush=True)

    print("[disconnect]", flush=True)
    c.disconnect()
    for _ in range(60):
        time.sleep(1)
        if c.snap.state.value == "stopped":
            break
    print(f"[done] state={c.snap.state.value} nft={nft_present()} "
          f"tor={tor_pids()}", flush=True)
    for line in log:
        print("   ", line, flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
