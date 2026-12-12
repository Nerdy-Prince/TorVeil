#!/usr/bin/env python3
"""Prove Gateway mode really serves Tor on the ports the user picked.

Starts Tor through the Controller in GATEWAY mode with non-default ports,
then connects to those exact ports (as another app or device would) and
confirms the exit is a Tor node.  Finishes by disconnecting and checking the
ports are closed again.
"""

from __future__ import annotations

import socket
import sys
import time

from torveil import verify
from torveil.controller import Controller, Mode
from torveil.gateway import GatewayConfig

# Deliberately non-default ports to prove the user-chosen-port path.
SOCKS_PORT = 9152
HTTP_PORT = 9153


def port_open(port: int, host: str = "127.0.0.1") -> bool:
    try:
        with socket.create_connection((host, port), timeout=4):
            return True
    except OSError:
        return False


def main() -> int:
    ok_all = True
    log = []
    c = Controller(on_log=log.append)
    c.snap.mode = Mode.GATEWAY

    cfg = GatewayConfig(enabled=True, socks_port=SOCKS_PORT,
                        http_port=HTTP_PORT, bind_all=True, scope="lan",
                        open_socks=True, open_http=True)
    accepted, msg = c.set_gateway(cfg)
    print(f"[config] {msg}")
    if not accepted:
        return 1

    print(f"[connect] gateway on SOCKS {SOCKS_PORT} / HTTP {HTTP_PORT}")
    c.connect()
    for _ in range(120):
        time.sleep(2)
        if c.snap.state.value in ("connected", "error", "stopped"):
            break
    print(f"  state={c.snap.state.value} {c.snap.summary!r}")
    print(f"  urls={c.snap.gateway_urls}")
    if c.snap.state.value != "connected":
        for line in log:
            print("   ", line)
        return 1
    ok_all &= bool(c.snap.gateway_urls)

    # Both listeners really answer on their own ports.
    print(f"[ports] socks open={port_open(SOCKS_PORT)} "
          f"http open={port_open(HTTP_PORT)}")
    ok_all &= port_open(SOCKS_PORT) and port_open(HTTP_PORT)

    # Traffic through the SOCKS port exits via Tor.
    v1 = verify.check_port(SOCKS_PORT, "127.0.0.1", socks=True, timeout=40)
    print(f"[socks ] is_tor={v1.is_tor} ip={v1.ip}")
    ok_all &= v1.is_tor

    # Traffic through the HTTP port exits via Tor.
    v2 = verify.check_port(HTTP_PORT, "127.0.0.1", socks=False, timeout=40)
    print(f"[http  ] is_tor={v2.is_tor} ip={v2.ip}")
    ok_all &= v2.is_tor

    # Reachable on the LAN address too, as a phone would see it.
    lan_ip = verify_local_ip()
    if lan_ip:
        v3 = verify.check_port(SOCKS_PORT, lan_ip, socks=True, timeout=40)
        print(f"[lan   ] {lan_ip}:{SOCKS_PORT} is_tor={v3.is_tor} ip={v3.ip}")
        ok_all &= v3.is_tor

    print("[disconnect]")
    c.disconnect()
    for _ in range(60):
        time.sleep(1)
        if c.snap.state.value == "stopped":
            break
    closed = not port_open(SOCKS_PORT) and not port_open(HTTP_PORT)
    print(f"  state={c.snap.state.value} ports closed={closed}")
    ok_all &= closed
    print(f"  gateway_active={c.snap.gateway_active}")

    print("=" * 60)
    print(" GATEWAY TEST PASSED ✔" if ok_all else " GATEWAY TEST FAILED ✘")
    print("=" * 60)
    return 0 if ok_all else 1


def verify_local_ip() -> str:
    """The machine's LAN address, or '' when there is none."""
    import subprocess
    try:
        p = subprocess.run(["ip", "-4", "-o", "addr", "show", "scope", "global"],
                           capture_output=True, text=True, timeout=10)
    except OSError:
        return ""
    for line in p.stdout.splitlines():
        parts = line.split()
        if len(parts) > 3 and parts[1] != "lo":
            return parts[3].split("/")[0]
    return ""


if __name__ == "__main__":
    sys.exit(main())