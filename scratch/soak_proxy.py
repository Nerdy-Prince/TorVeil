#!/usr/bin/env python3
"""Long, no-root soak: keep Tor up and prove the tunnel path stays alive.

Every sample: is Tor still running, does SOCKS still yield a Tor exit, and
does a raw-IP request still report a Tor exit.  Designed to run for many hours
and to never need a password.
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
from torveil.tor_manager import TorManager  # noqa: E402

DURATION = int(os.environ.get("SOAK_SECONDS", "7200"))


def tor_idle_ok() -> bool:
    return subprocess.run(["pgrep", "-x", "tor"],
                          capture_output=True).returncode == 0


def main() -> int:
    m = TorManager()
    ok, msg = m.start()
    print(f"[start] {ok} {msg}", flush=True)
    if not ok:
        return 1
    print(f"[boot] {m.wait_bootstrapped(timeout=180)}", flush=True)

    start = time.time()
    fails = 0
    checks = 0
    while time.time() - start < DURATION:
        el = int(time.time() - start)
        if not m.is_running() or not tor_idle_ok():
            print(f"[{el:5d}s] *** TOR DIED ***", flush=True)
            return 2
        v = verify.check(config.SOCKS_PORT, config.HTTP_PORT, timeout=30)
        checks += 1
        if v.is_tor:
            print(f"[{el:5d}s] ok ip={v.ip} progress={m.progress}", flush=True)
        else:
            fails += 1
            print(f"[{el:5d}s] FAIL is_tor=False detail={v.detail[:90]}",
                  flush=True)
        time.sleep(20)

    print(f"[done] checks={checks} fails={fails}", flush=True)
    m.stop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
