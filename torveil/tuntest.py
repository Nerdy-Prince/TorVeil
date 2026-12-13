#!/usr/bin/env python3
"""End-to-end proof for the Arman-style TUN full tunnel (needs admin rights).

It starts userspace Tor, brings up the sing-box TUN through the Controller
(exactly what the GUI's Connect button does), then checks — with plain,
proxy-free requests — that:

* a normal program's DNS resolves to a *fake* address (fake-IP),
* its TCP really exits through Tor,
* a provider API (the 9Router case) is reachable and answers,
* and Disconnect removes the TUN interface and the policy rules.

Run it on a desktop session with admin rights available:

    PYTHONPATH=. python3 -m torveil.tuntest
"""
from __future__ import annotations

import subprocess
import sys
import time

from torveil import tunmode, verify
from torveil.controller import Controller, Mode


def sh(args, timeout=60):
    import os
    import signal
    p = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                         text=True, start_new_session=True)
    try:
        out, _ = p.communicate(timeout=timeout)
        return out.strip()
    except subprocess.TimeoutExpired:
        try:
            os.killpg(p.pid, signal.SIGKILL)
        except OSError:
            p.kill()
        return "(timed out)"


def main():
    ok_all = True
    log = []

    if not tunmode.available():
        print("sing-box not found — Full-tunnel will use the firewall backend.")
        return 2

    c = Controller(on_log=log.append)
    c.snap.mode = Mode.TUNNEL

    print("[connect] Full tunnel (TUN backend) — approve the admin prompt")
    c.connect()
    for _ in range(150):
        time.sleep(2)
        if c.snap.state.value in ("connected", "error", "stopped"):
            break
    print(f"  state={c.snap.state.value} summary={c.snap.summary!r}")
    print(f"  backend={getattr(c, 'tunnel_backend', '?')} "
          f"exit={c.snap.exit_ip} is_tor={c.snap.is_tor}")
    if c.snap.state.value != "connected":
        for line in log:
            print("   ", line)
        return 1
    ok_all &= getattr(c, "tunnel_backend", "") == "tun"

    print("[iface] torveil0 present:",
          bool(sh(["ip", "link", "show", tunmode.INTERFACE_NAME])))
    print("[rules] ip rule dump:")
    print("  " + sh(["ip", "rule", "show"]).replace("\n", "\n  "))

    print("[dns] fake-IP resolution (a real app sees a fake address)")
    getent = sh(["getent", "ahosts", "integrate.api.nvidia.com"], timeout=20)
    print("  " + getent.replace("\n", " | "))
    ok_all &= "198.19." in getent or "198.18." in getent

    print("[tcp] proxy-free Tor check")
    v = verify.check_tunnel(timeout=45)
    print(f"  via={v.via_proxy} is_tor={v.is_tor} ip={v.ip}")
    ok_all &= v.ok

    print("[provider] a real API call through the tunnel (the 9Router case)")
    r = sh(["curl", "-sS", "--max-time", "40", "-o", "/dev/null",
            "-w", "%{http_code}", "-4",
            "https://integrate.api.nvidia.com/v1/models"], timeout=50)
    print(f"  nvidia /v1/models -> {r}")
    ok_all &= r.isdigit() and r[0] in "234"  # 200/401/403 all prove reachability

    print("[disconnect]")
    c.disconnect()
    for _ in range(60):
        time.sleep(1)
        if c.snap.state.value == "stopped":
            break
    iface_gone = not sh(["ip", "link", "show", tunmode.INTERFACE_NAME])
    print(f"  iface removed: {iface_gone}")
    ok_all &= iface_gone
    rules = sh(["ip", "rule", "show"])
    ours = [l for l in rules.splitlines() if f"lookup {tunmode.ROUTE_TABLE}" in l]
    print(f"  our rules removed: {not ours}")
    ok_all &= not ours
    print(f"  direct ip back: {verify.direct_ip() or 'UNREACHABLE'}")

    print("[log]")
    for line in log:
        print("   ", line)
    print("=" * 60)
    print(" TUN FULL-TUNNEL TEST PASSED ✔" if ok_all
          else " TUN FULL-TUNNEL TEST FAILED ✘")
    print("=" * 60)
    return 0 if ok_all else 1


if __name__ == "__main__":
    sys.exit(main())
