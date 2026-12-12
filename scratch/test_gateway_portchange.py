#!/usr/bin/env python3
"""Changing gateway ports between sessions must actually move the listeners.

Scenario: connect on 9152/9153, disconnect, change to 9162/9163 and connect
again with a *leftover* Tor still running — the old listeners must be replaced
and only the new ports must answer.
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


def listening(port: int) -> bool:
    out = subprocess.run(["ss", "-ltn"], capture_output=True, text=True).stdout
    return f":{port} " in out


def cfg(s, h):
    return GatewayConfig(enabled=True, socks_port=s, http_port=h, bind_all=False,
                         scope="local", open_socks=True, open_http=True)


def connect(c):
    c.snap.mode = Mode.GATEWAY
    c.connect()
    for _ in range(90):
        time.sleep(2)
        if c.snap.state.value in ("connected", "error", "stopped"):
            break
    return c.snap.state.value


def main() -> int:
    c = Controller()
    ok, msg = c.set_gateway(cfg(9152, 9153))
    print(f"[set A] {ok} {msg}", flush=True)
    print(f"[A] state={connect(c)}", flush=True)
    if c.snap.state.value != "connected":
        return 1

    # Change ports *without* disconnecting first, then reconnect.
    c.disconnect()
    for _ in range(40):
        time.sleep(1)
        if c.snap.state.value == "stopped":
            break

    ok, msg = c.set_gateway(cfg(9162, 9163))
    print(f"[set B] {ok} {msg}", flush=True)
    print(f"[B] state={connect(c)}", flush=True)
    a_old = listening(9152) or listening(9153)
    b_new = listening(9162) and listening(9163)
    print(f"  old ports still open: {a_old}  new ports open: {b_new}", flush=True)

    v = verify.check_port(9162, "127.0.0.1", socks=True, timeout=30)
    print(f"  verify 9162 is_tor={v.is_tor} ip={v.ip}", flush=True)

    c.disconnect()
    for _ in range(30):
        time.sleep(1)
        if c.snap.state.value == "stopped":
            break
    time.sleep(2)
    closed = not any(listening(p) for p in (9152, 9153, 9162, 9163))
    print(f"  all closed after disconnect: {closed}", flush=True)

    ok = b_new and not a_old and v.is_tor and closed
    print("=" * 60)
    print(" GATEWAY PORT-CHANGE OK ✔" if ok else " GATEWAY PORT-CHANGE BUG ✘")
    print("=" * 60)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())