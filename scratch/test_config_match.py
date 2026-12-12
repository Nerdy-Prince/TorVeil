#!/usr/bin/env python3
"""Config-change detection: a leftover Tor must be restarted when settings change."""

from __future__ import annotations

import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from torveil.gateway import GatewayConfig  # noqa: E402
from torveil.tor_manager import TorManager  # noqa: E402

ok = True


def check(name, cond):
    global ok
    print(f"  {'PASS' if cond else 'FAIL'}  {name}", flush=True)
    ok = ok and cond


m = TorManager()
m.start(transparent=False)
time.sleep(3)
check("proxy config matches itself",
      m.running_config_matches(transparent=False))
check("proxy config does NOT match tunnel",
      not m.running_config_matches(transparent=True))
gw_other = GatewayConfig(enabled=True, socks_port=9999, http_port=9998)
check("proxy config does NOT match a gateway",
      not m.running_config_matches(transparent=False, gateway=gw_other))
check("proxy config does NOT match a country",
      not m.running_config_matches(transparent=False, exit_country="US"))
m.stop()

m2 = TorManager()
gw = GatewayConfig(enabled=True, socks_port=9152, http_port=9153,
                   bind_all=False, scope="local")
m2.start(gateway=gw, exit_country="DE")
time.sleep(3)
check("gateway+DE matches itself",
      m2.running_config_matches(transparent=False, gateway=gw,
                                exit_country="DE"))
check("gateway+DE does NOT match US",
      not m2.running_config_matches(transparent=False, gateway=gw,
                                    exit_country="US"))
check("gateway+DE does NOT match other ports",
      not m2.running_config_matches(
          transparent=False,
          gateway=GatewayConfig(enabled=True, socks_port=9172, http_port=9173),
          exit_country="DE"))
m2.stop()

print("=" * 60)
print(" CONFIG-CHANGE DETECTION PASSED ✔" if ok
      else " CONFIG-CHANGE DETECTION FAILED ✘")
print("=" * 60)
sys.exit(0 if ok else 1)
