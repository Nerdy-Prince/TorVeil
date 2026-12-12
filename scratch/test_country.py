#!/usr/bin/env python3
"""Prove exit-country selection end to end (through the real Controller)."""

from __future__ import annotations

import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from torveil import config, verify  # noqa: E402
from torveil.controller import Controller, Mode  # noqa: E402

COUNTRY = (sys.argv[1] if len(sys.argv) > 1 else "US").upper()


def main() -> int:
    c = Controller()
    c.snap.mode = Mode.PROXY
    ok, msg = c.set_country(COUNTRY)
    print(f"[country] {msg}", flush=True)
    if not ok:
        return 1

    c.connect()
    for _ in range(120):
        time.sleep(2)
        if c.snap.state.value in ("connected", "error", "stopped"):
            break
    print(f"  state={c.snap.state.value}", flush=True)
    if c.snap.state.value != "connected":
        return 1

    seen = ""
    for _ in range(6):
        seen = verify.exit_country(config.SOCKS_PORT)
        print(f"  exit {c.snap.exit_ip} -> country {seen!r}", flush=True)
        if seen == COUNTRY:
            break
        time.sleep(3)

    c.disconnect()
    for _ in range(30):
        time.sleep(1)
        if c.snap.state.value == "stopped":
            break

    ok = seen == COUNTRY
    print("=" * 60)
    print(f" EXIT COUNTRY {COUNTRY} OK ✔" if ok
          else f" EXIT COUNTRY {COUNTRY} MISMATCH ✘ (got {seen!r})")
    print("=" * 60)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
