#!/usr/bin/env python3
"""Reproduce the 'port already in use' bug on app restart.

Starts Gateway mode (which opens real Tor listeners), drives traffic through
them to create TIME_WAIT sockets, stops Tor, then immediately checks
GatewayConfig.availability() — as the app does on the next launch.
"""

from __future__ import annotations

import socket
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from torveil import verify  # noqa: E402
from torveil.controller import Controller, Mode  # noqa: E402
from torveil.gateway import GatewayConfig  # noqa: E402

SOCKS = 9152
HTTP = 9153


def timewait_count(port: int) -> int:
    out = subprocess.run(["ss", "-tan"], capture_output=True, text=True).stdout
    n = 0
    for line in out.splitlines():
        if f":{port} " in line or f":{port}\t" in line:
            if "TIME-WAIT" in line:
                n += 1
    return n


def plain_bind_free(port: int) -> bool:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        s.bind(("0.0.0.0", port))
        return True
    except OSError:
        return False
    finally:
        s.close()


def so_reuse_bind_free(port: int) -> bool:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        s.bind(("0.0.0.0", port))
        return True
    except OSError:
        return False
    finally:
        s.close()


def main() -> int:
    c = Controller()
    c.snap.mode = Mode.GATEWAY
    c.set_gateway(GatewayConfig(enabled=True, socks_port=SOCKS, http_port=HTTP,
                                bind_all=True, scope="lan",
                                open_socks=True, open_http=True))
    print("[connect] gateway…", flush=True)
    c.connect()
    for _ in range(90):
        time.sleep(2)
        if c.snap.state.value in ("connected", "error", "stopped"):
            break
    print(f"  state={c.snap.state.value}", flush=True)
    if c.snap.state.value != "connected":
        return 1

    # Drive several requests through both listeners to leave TIME_WAIT behind.
    for _ in range(3):
        verify.check_port(SOCKS, "127.0.0.1", socks=True, timeout=20)
        verify.check_port(HTTP, "127.0.0.1", socks=False, timeout=20)

    print("[disconnect]", flush=True)
    c.disconnect()
    for _ in range(60):
        time.sleep(1)
        if c.snap.state.value == "stopped":
            break

    print(f"  TIME-WAIT on {SOCKS}: {timewait_count(SOCKS)}", flush=True)
    print(f"  plain bind free: {plain_bind_free(SOCKS)}", flush=True)
    print(f"  SO_REUSEADDR bind free: {so_reuse_bind_free(SOCKS)}", flush=True)

    cfg = GatewayConfig(enabled=True, socks_port=SOCKS, http_port=HTTP,
                        bind_all=True, scope="lan",
                        open_socks=True, open_http=True)
    busy = cfg.availability()
    print(f"  GatewayConfig.availability() -> {busy}", flush=True)
    print("=" * 60)
    ok = not busy
    print(" PORT REUSE OK ✔" if ok else " PORT STILL REPORTED BUSY ✘")
    print("=" * 60)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
