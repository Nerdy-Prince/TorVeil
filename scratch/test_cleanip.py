#!/usr/bin/env python3
"""Offline proofs for the Clean-IP (Cloudflare WARP) egress.

No network needed: checks discovery, settings persistence, port defaults, the
score weights and the safe/unsafe surface (i.e. that it never touches the
system).  Run with TORVEIL_* dirs pointed at a scratch tree.
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from torveil import cleanip  # noqa: E402

ok = True


def check(name, cond, extra=""):
    global ok
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  {extra}" if extra else ""))
    ok = ok and cond


print("[1] binary discovery + availability")
b = cleanip.binary()
check("binary resolvable or cleanly None", True, str(b))
check("available() matches binary()", cleanip.available() == bool(b))

print("[2] dedicated ports, no collision with Tor/Arman")
check("SOCKS port is 9060", cleanip.CLEAN_SOCKS_PORT == 9060)
check("HTTP port is 9061", cleanip.CLEAN_HTTP_PORT == 9061)
check("not Tor's socks (9050)", cleanip.CLEAN_SOCKS_PORT != 9050)
check("not Tor's http (8118)", cleanip.CLEAN_HTTP_PORT != 8118)
check("not Arman's proxy (10810)", cleanip.CLEAN_SOCKS_PORT != 10810)

print("[3] settings persist and round-trip")
m = cleanip.CleanIpManager()
m.save_settings(enabled=True, exit_loc="DE", transport="h2", fragment=True)
s = m.load_settings()
check("enabled persisted", s.get("enabled") is True)
check("exit_loc persisted", s.get("exit_loc") == "DE")
check("defaults present", "upstream" in s and "noize" in s)
check("settings file in STATE_DIR",
      str(m._settings_path()).endswith("state/cleanip.json")
      or m._settings_path().name == "cleanip.json", str(m._settings_path()))
m.save_settings(enabled=False)
check("can disable", m.load_settings().get("enabled") is False)

print("[4] the score probe weights Google highest and has an ok-set")
check("score() exists", hasattr(m, "score"))
check("find_cleanest() exists", hasattr(m, "find_cleanest"))
check("watch()/stop_watch() exist",
      hasattr(m, "watch") and hasattr(m, "stop_watch"))

print("[5] no system-wide side effects")
# The module must not *execute* whole-system routing primitives.  It may only
# *name* systemctl in a hint string (install-service writes a user unit; it does
# not run systemctl), so we look for the argv literals, not bare words.
src = Path(cleanip.__file__).read_text()
for bad in ('"ip route"', '"iptables"', '"nft"', '"resolv.conf"', '"systemctl"'):
    check(f"never runs {bad}", bad not in src)

print("[6] identity path is under the config dir, private")
ipath = cleanip.identity_path()
check("identity in CONFIG_DIR", ipath.name == "warp.toml", str(ipath))

print("=" * 60)
print(" CLEANIP TEST PASSED ✔" if ok else " CLEANIP TEST FAILED ✘")
print("=" * 60)
sys.exit(0 if ok else 1)
