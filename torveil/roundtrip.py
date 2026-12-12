#!/usr/bin/env python3
"""Drive the Controller exactly like the GUI buttons do.

Proves the Connect -> Disconnect round trip leaves nothing behind, which is
what the window's big button triggers.
"""

from __future__ import annotations

import subprocess
import sys
import time

from torveil.controller import Controller, Mode


def sh(args, timeout=40):
    """Run a command with a hard timeout that also kills its children.

    ``subprocess.run(timeout=…)`` only kills the direct child; a killed
    ``pkexec`` leaves a grandchild holding the pipe, and the read blocks
    forever.  Own session + killpg avoids that.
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


def main():
    ok_all = True
    log = []
    c = Controller(on_log=log.append)
    c.snap.mode = Mode.PROXY

    print("[connect]")
    c.connect()
    for _ in range(90):
        time.sleep(2)
        if c.snap.state.value in ("connected", "error", "stopped"):
            break
    print(f"  state={c.snap.state.value} summary={c.snap.summary!r}")
    print(f"  proxy_active={c.snap.proxy_active} exit={c.snap.exit_ip} "
          f"is_tor={c.snap.is_tor}")
    ok_all &= c.snap.state.value == "connected" and c.snap.is_tor

    print("[disconnect]")
    c.disconnect()
    for _ in range(60):
        time.sleep(1)
        if c.snap.state.value == "stopped":
            break
    print(f"  state={c.snap.state.value} summary={c.snap.summary!r}")

    print("[leftovers]")
    checks = {
        "gsettings mode": sh(["gsettings", "get", "org.gnome.system.proxy",
                              "mode"]),
        "xfce proxy use": sh(["xfconf-query", "-c", "xfce4-session", "-p",
                              "/startup/proxy/use"]),
        "chrome policy": sh(["ls", "/etc/opt/chrome/policies/managed"]),
        "firefox policy": sh(["cat", "/etc/firefox/policies/policies.json"]),
        "snap firefox policy": sh(["cat",
                                   "/var/snap/firefox/current/distribution/"
                                   "policies.json"]),
        "tor procs": sh(["pgrep", "-a", "-x", "tor"]),
        "env.d": sh(["ls", "/home/" + __import__("getpass").getuser()
                     + "/.config/environment.d/torveil.conf"]),
    }
    for k, v in checks.items():
        print(f"  {k:22} -> {v[:80] or '(empty)'}")

    ok_all &= checks["gsettings mode"].strip("'") == "none"
    ok_all &= checks["xfce proxy use"].strip() == "0"
    ok_all &= not checks["tor procs"]
    ok_all &= "torveil" not in checks["chrome policy"].lower()
    ok_all &= "Proxy" not in checks["firefox policy"]
    ok_all &= "Proxy" not in checks["snap firefox policy"]
    # "cannot access ... /torveil.conf: No such file" means it is gone.
    ok_all &= "No such file" in checks["env.d"]

    print("[log]")
    for line in log:
        print("   ", line)
    print("=" * 60)
    print(" CONTROLLER ROUND-TRIP PASSED ✔" if ok_all
          else " CONTROLLER ROUND-TRIP FAILED ✘")
    print("=" * 60)
    return 0 if ok_all else 1


if __name__ == "__main__":
    sys.exit(main())