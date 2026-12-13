#!/usr/bin/env python3
"""Security guard: the tunnel ruleset must never exempt a whole uid.

A same-user Tor daemon exempted by uid would leak *all* the user's traffic, so
this test asserts the generated ruleset only ever contains a cgroup exemption,
and that both entry points refuse to build rules without a cgroup.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from torveil import nftrules  # noqa: E402
from torveil.tunnel import TunnelManager  # noqa: E402

ok = True


def check(name, cond):
    global ok
    print(f"  {'PASS' if cond else 'FAIL'}  {name}", flush=True)
    ok = ok and cond


print("[1] ruleset with a cgroup uses the cgroup match, never skuid")
cg = "user.slice/user-1000.slice/user@1000.service/app.slice/torveil-tor.scope"
r = nftrules.build_rules(trans_port=9040, dns_port=5399, cgroup=cg, uid=1000)
check("contains cgroupv2 match", "socket cgroupv2" in r)
check("never contains skuid", "skuid" not in r)

print("[2] no cgroup -> no exemption rule at all (no silent leak)")
r0 = nftrules.build_rules(trans_port=9040, dns_port=5399, cgroup="", uid=1000)
check("no cgroupv2", "socket cgroupv2" not in r0)
check("no skuid", "skuid" not in r0)

print("[2b] full tunnel fails closed for non-DNS UDP and IPv6")
check("has block_udp chain", "chain block_udp" in r)
check("has block_ipv6 chain", "chain block_ipv6" in r)
# The UDP chain must actually drop, not just match.  (Split on the closing
# brace of the chain body: `}}\n    }}` ends it.)
udp_chain = r[r.index("chain block_udp"): r.index("chain block_udp") + 1600]
check("block_udp drops", "drop" in udp_chain)
check("block_udp exempts loopback", "ip daddr 127.0.0.0/8 return" in udp_chain)

print("[3] TunnelManager refuses to apply without a cgroup")
t = TunnelManager(tor_pid=None)
try:
    t.rules()
    check("rules() raised", False)
except RuntimeError:
    check("rules() raised", True)
applied, msg = t.apply()
check("apply() refused", applied is False and "cgroup" in msg)

print("=" * 60)
print(" TUNNEL SAFETY GUARD PASSED ✔" if ok else " TUNNEL SAFETY GUARD FAILED ✘")
print("=" * 60)
sys.exit(0 if ok else 1)
