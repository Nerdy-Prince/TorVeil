#!/usr/bin/env python3
"""Verify exit-country via Tor's OWN GeoIP (ip-to-country), no external API."""

from __future__ import annotations

import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from torveil import config, verify  # noqa: E402
from torveil.tor_manager import TorManager  # noqa: E402

COUNTRY = (sys.argv[1] if len(sys.argv) > 1 else "DE").upper()


def main() -> int:
    m = TorManager()
    ok, msg = m.start(exit_country=COUNTRY)
    print(f"[start] {ok} {msg}", flush=True)
    if not ok:
        return 1
    print(f"[boot] {m.wait_bootstrapped(timeout=150)}", flush=True)

    tc = m.control()
    got = ""
    ip = ""
    for _ in range(10):
        v = verify.check(config.SOCKS_PORT, config.HTTP_PORT, timeout=30)
        ip = v.ip
        got = tc.circuit_country(ip)
        print(f"  exit {ip} -> {got!r} (is_tor={v.is_tor})", flush=True)
        if got == COUNTRY:
            break
        time.sleep(4)

    m.stop()
    ok = got == COUNTRY
    print("=" * 60)
    print(f" TOR-GEOIP COUNTRY {COUNTRY} OK ✔" if ok
          else f" TOR-GEOIP COUNTRY {COUNTRY} MISMATCH ✘ (got {got!r})")
    print("=" * 60)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
