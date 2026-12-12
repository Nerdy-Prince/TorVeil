#!/usr/bin/env python3
"""Long tunnel soak with self-heal + crash detection.

Applies the tunnel once through the real Controller, then samples for the whole
duration: table presence, Tor alive, supervisor armed, and a real through-Tor
verification.  Prints a line whenever anything changes.
"""

from __future__ import annotations

import os
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from torveil import config, verify  # noqa: E402
from torveil.controller import Controller, Mode  # noqa: E402

DURATION = int(os.environ.get("SOAK_SECONDS", "3600"))


def nft_present() -> bool:
    p = subprocess.run(["pkexec", "nft", "list", "table", "inet", "torveil"],
                       capture_output=True, text=True, timeout=20)
    return "table inet torveil" in p.stdout


def tor_alive() -> bool:
    return subprocess.run(["pgrep", "-x", "tor"],
                          capture_output=True).returncode == 0


def sup_alive() -> bool:
    pf = config.STATE_DIR / "tunnel_supervisor.pid"
    try:
        pid = int(pf.read_text().strip())
    except (OSError, ValueError):
        return False
    return Path(f"/proc/{pid}").exists()


def main() -> int:
    log = []
    c = Controller(on_log=log.append)
    c.snap.mode = Mode.TUNNEL
    c.connect()
    for _ in range(120):
        time.sleep(2)
        if c.snap.state.value in ("connected", "error", "stopped"):
            break
    print(f"[start] state={c.snap.state.value} {c.snap.summary!r}", flush=True)
    if c.snap.state.value != "connected":
        for line in log:
            print("   ", line, flush=True)
        return 1

    start = time.time()
    prev = None
    fails = 0
    while time.time() - start < DURATION:
        row = (c.snap.state.value, nft_present(), tor_alive(), sup_alive())
        v = verify.check_tunnel(timeout=30)
        el = int(time.time() - start)
        if prev is not None and row != prev:
            print(f"[{el:5d}s] *** CHANGE *** {prev} -> {row}", flush=True)
            for line in log[-10:]:
                print("        log:", line, flush=True)
            log.clear()
        prev = row
        if not v.is_tor:
            fails += 1
            print(f"[{el:5d}s] NOT TOR: {v.detail[:100]}", flush=True)
        else:
            print(f"[{el:5d}s] ok ip={v.ip}", flush=True)
        time.sleep(15)

    print(f"[done] fails={fails} state={c.snap.state.value}", flush=True)
    c.disconnect()
    time.sleep(6)
    print(f"[after] nft={nft_present()} tor={tor_alive()} sup={sup_alive()}",
          flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())