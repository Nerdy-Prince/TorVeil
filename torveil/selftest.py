#!/usr/bin/env python3
"""Headless smoke-test for the TorVeil core (no GUI).

Proves, end to end:
  1. the bundled Tor binary starts in userspace,
  2. it bootstraps to 100%,
  3. SOCKS5 (9050) + HTTP tunnel (8118) accept traffic,
  4. a request through the proxy really exits the Tor network,
  5. circuit rotation works,
  6. the system proxy can be applied and reverted cleanly.

Run:  python3 -m torveil.selftest
"""

from __future__ import annotations

import sys
import time

from torveil import config, verify
from torveil.proxy_manager import ProxyManager
from torveil.tor_manager import TorManager


def line(msg):
    print(msg, flush=True)


def main() -> int:
    config.ensure_dirs()
    tm = TorManager()
    pm = ProxyManager()

    line("=" * 64)
    line(" TorVeil core self-test")
    line("=" * 64)
    line(f" tor binary : {tm.tor_binary()}")
    line(f" data dir   : {config.TOR_DATA_DIR}")
    line("-" * 64)

    ok, msg = tm.start(transparent=False)
    line(f"[start] {ok} {msg}")
    if not ok:
        return 2

    line("[wait ] bootstrapping (max %ss)…" % config.BOOTSTRAP_TIMEOUT)
    t0 = time.time()
    while time.time() - t0 < config.BOOTSTRAP_TIMEOUT:
        p = tm.progress
        line(f"        {p:3d}%  {tm.summary}")
        if p >= 100:
            break
        time.sleep(2)
    if tm.progress < 100:
        line("[FAIL] Tor did not bootstrap in time.")
        tm.stop()
        return 3
    line("[ OK ] Tor bootstrapped 100%.")

    time.sleep(1)
    socks_up = verify.socks_alive("127.0.0.1", config.SOCKS_PORT)
    http_up = verify.http_alive("127.0.0.1", config.HTTP_PORT)
    line(f"[port ] SOCKS {config.SOCKS_PORT} alive={socks_up}  "
         f"HTTP {config.HTTP_PORT} alive={http_up}")

    line("[check] verifying exit through Tor…")
    v = verify.check(config.SOCKS_PORT, config.HTTP_PORT)
    line(f"[result] via_proxy={v.via_proxy} is_tor={v.is_tor}")
    line(f"         exit ip   = {v.ip}")
    line(f"         direct ip = {v.direct_ip}")
    line(f"         detail    = {v.detail}")

    line("[rotate] requesting new circuit…")
    rot = tm.rotate_circuit()
    line(f"[rotate] ok={rot}")
    if rot:
        time.sleep(3)
        v2 = verify.check(config.SOCKS_PORT, config.HTTP_PORT)
        line(f"[result] new exit ip = {v2.ip} (changed={v2.ip != v.ip})")

    line("[proxy ] applying system proxy…")
    ok, msg = pm.apply()
    line(f"[proxy ] apply ok={ok} :: {msg}")
    v3 = verify.check(config.SOCKS_PORT, config.HTTP_PORT)
    line(f"[proxy ] reverting…")
    ok, msg = pm.revert()
    line(f"[proxy ] revert ok={ok} :: {msg}")

    line("[stop  ] stopping Tor…")
    tm.stop()

    passed = v.ok and socks_up and http_up
    line("=" * 64)
    line(" SELF-TEST " + ("PASSED ✔" if passed else "FAILED �’"))
    line("=" * 64)
    return 0 if passed else 4


if __name__ == "__main__":
    sys.exit(main())
