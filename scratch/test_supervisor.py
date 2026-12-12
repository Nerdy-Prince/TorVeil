#!/usr/bin/env python3
"""Prove the crash-proof supervisor: kill the app, firewall must self-clear.

Runs a fake "app" that arms the supervisor through pkexec (exactly like the
GUI does), then this test SIGKILLs that app and checks that the `inet torveil`
table disappears without any further action.
"""

from __future__ import annotations

import os
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

DURATION = 300


def table_present() -> bool:
    p = subprocess.run(["pkexec", "nft", "list", "table", "inet", "torveil"],
                       capture_output=True, text=True, timeout=30)
    return "table inet torveil" in p.stdout


def direct_ok() -> bool:
    p = subprocess.run(["curl", "-4", "-sS", "--max-time", "8",
                        "https://1.1.1.1/cdn-cgi/trace"],
                       capture_output=True, text=True)
    return p.returncode == 0 and "ip=" in p.stdout


def main() -> int:
    app = subprocess.Popen(
        [sys.executable, "-c",
         "import sys,time; sys.path.insert(0, %r);"
         "from torveil.tunnel import TunnelManager;"
         "t=TunnelManager(tor_pid=%d);"
         "print(t.apply(), flush=True);"
         "open('/tmp/sup_app.pid','w').write(str(__import__('os').getpid()));"
         "time.sleep(%d)" % (
             str(ROOT),
             0,
             DURATION)],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    print("[app] arming supervisor via pkexec…", flush=True)
    line = app.stdout.readline()
    print(f"[app] {line.strip()}", flush=True)
    time.sleep(3)
    present = table_present()
    print(f"[check] table present after apply: {present}", flush=True)
    if not present:
        print("FAIL: supervisor did not apply the table")
        app.kill()
        return 1

    print(f"[kill] SIGKILL the app (pid {app.pid})", flush=True)
    app.send_signal(9)
    app.wait()

    cleared = False
    for _ in range(15):
        time.sleep(1)
        if not table_present():
            cleared = True
            break
    print(f"[check] table auto-cleared after app death: {cleared}", flush=True)
    print(f"[check] direct internet back: {direct_ok()}", flush=True)

    # tidy up no matter what
    subprocess.run(["pkexec", "nft", "delete", "table", "inet", "torveil"],
                   capture_output=True, timeout=30)

    ok = cleared and direct_ok()
    print("=" * 60)
    print(" SUPERVISOR CRASH-TEST PASSED \u2714" if ok
          else " SUPERVISOR CRASH-TEST FAILED \u2718")
    print("=" * 60)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
