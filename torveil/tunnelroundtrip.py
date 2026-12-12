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
    """Run a command with a hard timeout that also kills its children.

    ``subprocess.run(timeout=…)`` only kills the direct child.  A killed
    ``pkexec`` leaves its grandchild holding the stdout pipe open, so the read
    blocks forever and the whole test suite appears to hang.  Running each
    command in its own session and killing the *group* avoids that.
    """
    import os
    import signal

    proc = subprocess.Popen(args, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, text=True,
                            start_new_session=True)
    try:
        out, _ = proc.communicate(timeout=timeout)
        return out.strip()
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except OSError:
            proc.kill()
        try:
            proc.communicate(timeout=10)
        except subprocess.TimeoutExpired:
            pass
        return "(timed out)"


def firewall_present() -> bool:
    """Is the torveil table loaded?

    Read from the unprivileged nft (it shows nothing without root, so fall
    back to the state file the privileged helper writes).
    """
    if "torveil" in sh(["nft", "list", "tables"], timeout=20):
        return True
    from torveil.tunnel import STATE_FILE
    return STATE_FILE.exists()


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

    tables_present = firewall_present()
    print(f"  nft torveil removed: {not tables_present}")
    ok_all &= not tables_present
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