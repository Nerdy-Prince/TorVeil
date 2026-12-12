#!/usr/bin/env python3
"""Drive the Controller in FULL-TUNNEL mode, exactly like the GUI.

This is the last-mile proof for tunnel mode: it uses the same Controller
methods the buttons call (including the pkexec elevation), then checks with
plain, proxy-free requests that the whole machine is on Tor, and finally
disconnects and confirms the firewall is gone.
"""

from __future__ import annotations

import subprocess
import sys
import time

from torveil import verify
from torveil.controller import Controller, Mode


def sh(args, timeout=40):
    p = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
    return (p.stdout + p.stderr).strip()


def main():
    ok_all = True
    log = []
    c = Controller(on_log=log.append)
    c.snap.mode = Mode.TUNNEL

    print("[connect] full tunnel (will ask for admin rights via pkexec)")
    c.connect()
    for _ in range(120):
        time.sleep(2)
        if c.snap.state.value in ("connected", "error", "stopped"):
            break
    print(f"  state={c.snap.state.value} summary={c.snap.summary!r}")
    print(f"  tunnel_active={c.snap.tunnel_active} exit={c.snap.exit_ip} "
          f"is_tor={c.snap.is_tor}")
    if c.snap.state.value != "connected":
        for line in log:
            print("   ", line)
        return 1

    tables = sh(["pkexec", "nft", "list", "tables"], timeout=60)
    print(f"  nft table present: {'torveil' in tables}")

    v = verify.check_tunnel(timeout=45)
    print(f"  proxy-free check: via_tunnel={v.via_proxy} is_tor={v.is_tor} "
          f"ip={v.ip}")
    print(f"  {v.detail}")
    ok_all &= v.ok

    rc = sh(["curl", "-4", "-sS", "--max-time", "35",
             "https://1.1.1.1/cdn-cgi/trace"])
    print(f"  raw-IP egress: {'loc=T1' in rc} "
          f"({[l for l in rc.splitlines() if l.startswith(('ip=', 'loc='))]})")
    ok_all &= "loc=T1" in rc

    print("[disconnect]")
    c.disconnect()
    for _ in range(60):
        time.sleep(1)
        if c.snap.state.value == "stopped":
            break
    print(f"  state={c.snap.state.value}")

    tables = sh(["pkexec", "nft", "list", "tables"], timeout=60)
    print(f"  nft torveil removed: {'torveil' not in tables}")
    ok_all &= "torveil" not in tables
    print(f"  tor procs: {sh(['pgrep', '-x', 'tor']) or '(none)'}")
    ok_all &= not sh(["pgrep", "-x", "tor"])
    print(f"  direct ip back: {verify.direct_ip() or 'UNREACHABLE'}")

    print("[log]")
    for line in log:
        print("   ", line)
    print("=" * 60)
    print(" TUNNEL ROUND-TRIP PASSED ✔" if ok_all
          else " TUNNEL ROUND-TRIP FAILED ✘")
    print("=" * 60)
    return 0 if ok_all else 1


if __name__ == "__main__":
    sys.exit(main())