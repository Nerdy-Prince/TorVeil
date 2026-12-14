#!/usr/bin/env python3
"""Rotate the Clean-IP WARP exit across countries and report each score."""
import sys
import time
from torveil import cleanip

UP = "socks5://127.0.0.1:10810"
CCS = sys.argv[1].split(",") if len(sys.argv) > 1 else ["DE", "NL", "FR"]
m = cleanip.CleanIpManager()
best = {"score": -1}
for cc in CCS:
    m.stop()
    time.sleep(2)
    ok, msg = m.start(exit_loc=cc, upstream=UP, wait=80)
    if not ok:
        print(f"{cc}: START FAILED {msg}", flush=True)
        continue
    s = m.score(timeout=15)
    print(f"{cc}: {s.get('summary','?')}  checks={s.get('checks')}", flush=True)
    if s.get("score", 0) > best["score"]:
        best = {**s, "cc": cc}
print("BEST:", best.get("cc"), best.get("summary"), flush=True)
m.stop()
time.sleep(2)
m.start(exit_loc=best.get("cc", ""), upstream=UP, wait=80)
print("left running on", best.get("cc"), flush=True)
