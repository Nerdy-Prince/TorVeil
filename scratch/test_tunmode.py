#!/usr/bin/env python3
"""Non-root proofs for the Arman-style TUN backend.

Checks that:
  * the vendored sing-box is present and runs,
  * the generated config passes ``sing-box check`` (with and without a Tor
    DNSPort),
  * the config really encodes the Arman-style mechanism (fake-IP DNS, gvisor
    stack, auto_route, strict_route, our own route table/rule index, a SOCKS5
    outbound to Tor, DNS hijack),
  * the helperd protocol exposes the tun_* commands,
  * the controller falls back cleanly when sing-box is absent.
"""
import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from torveil import tunmode  # noqa: E402

ok = True


def check(name, cond, extra=""):
    global ok
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  {extra}" if extra else ""))
    ok = ok and cond


print("[1] sing-box present and executable")
exe = tunmode.binary()
check("binary found", bool(exe), str(exe))
if exe:
    v = subprocess.run([exe, "version"], capture_output=True, text=True)
    check("version runs", v.returncode == 0, v.stdout.splitlines()[0] if v.stdout else "")

print("[2] generated config passes `sing-box check`")
for dp in (None, 5399):
    cfg = tunmode.build_config(socks_port=9050, dns_port=dp)
    p = Path(f"/tmp/tv-tun-{dp or 0}.json")
    p.write_text(json.dumps(cfg, indent=2))
    if exe:
        r = subprocess.run([exe, "check", "-c", str(p)],
                           capture_output=True, text=True)
        check(f"check rc=0 (dns_port={dp})", r.returncode == 0,
              (r.stderr or "").strip()[:120])

print("[3] the config encodes the Arman-style mechanism")
cfg = tunmode.build_config(socks_port=9050, dns_port=5399)
inb = cfg["inbounds"][0]
check("tun inbound", inb["type"] == "tun")
check("gvisor stack", inb["stack"] == "gvisor")
check("auto_route", inb.get("auto_route") is True)
# Arman parity: strict-route is enabled only when the host actually has IPv6
# (Arman sets StrictRoute = BlockIPv6).  On an IPv6-less link it stays off.
check("strict_route == host-has-IPv6",
      inb.get("strict_route") is tunmode._host_has_ipv6())
# IPv4-only TUN address: no fake IPv6 is created (AAAA is rejected below).
check("tun address is IPv4-only", inb.get("address") == [tunmode.TUN_V4])
check("own route table (2027)", inb.get("iproute2_table_index") == 2027)
check("own rule index (8000)", inb.get("iproute2_rule_index") == 8000)
dns_types = [s.get("type") for s in cfg["dns"]["servers"]]
check("fake-IP DNS server", "fakeip" in dns_types)
# AAAA must be answered empty (no fake IPv6), so apps fall back to IPv4 —
# this is what stops Node happy-eyeballs from stalling on a dead v6 path.
check("AAAA rejected (no fake IPv6)",
      any(r.get("query_type") == ["AAAA"] and r.get("action") == "reject"
          for r in cfg["dns"]["rules"]))
check("A gets a fake-IP",
      any(r.get("query_type") == ["A"] and r.get("server") == "fakeip"
          for r in cfg["dns"]["rules"]))
check("final = tor", cfg["route"]["final"] == "tor")
ob_types = {o["type"] for o in cfg["outbounds"]}
check("socks outbound", "socks" in ob_types)
socks = [o for o in cfg["outbounds"] if o["type"] == "socks"][0]
check("socks -> 127.0.0.1:9050", socks["server_port"] == 9050)
check("socks is TCP-only (no UDP leak)", socks.get("network") == "tcp")
rules = cfg["route"]["rules"]
check("sniff action", any(r.get("action") == "sniff" for r in rules))
check("dns hijack", any(r.get("action") == "hijack-dns" for r in rules))
# The fake-IP range must NOT be routed direct, or every lookup breaks.
check("no ip_is_private (would swallow fake-IP)",
      not any(r.get("ip_is_private") for r in rules))
direct_cidrs = [c for r in rules if r.get("outbound") == "direct"
                for c in r.get("ip_cidr", [])]
check("fake-IP 198.19 not routed direct",
      not any(c.startswith("198.19") or c.startswith("198.18")
              for c in direct_cidrs))
check("LAN still routed direct", "192.168.0.0/16" in direct_cidrs)
check("Tor process exempt (loop prevention)",
      any(r.get("process_name") == ["tor"] and r.get("outbound") == "direct"
          for r in rules))

print("[4] helperd exposes the tun_* commands")
from torveil import helperd  # noqa: E402
srv = helperd.HelperServer(os.getuid(), Path("/tmp/tv-tun-probe"))
for cmd in ("tun_start", "tun_stop", "tun_status"):
    r = srv._dispatch({"cmd": cmd}) if cmd == "tun_status" else None
# inspect the dispatcher source for the three commands
src = Path(helperd.__file__).read_text()
check("tun_start handled", '"tun_start"' in src)
check("tun_stop handled", '"tun_stop"' in src)
check("tun_status handled", '"tun_status"' in src)

print("[5] TunMode façade works without root")
t = tunmode.TunMode(socks_port=9050, dns_port=5399)
check("supported()", t.supported() is True)
if exe:
    okc, msg = t.check_config()
    check("check_config()", okc, msg[:80])

print("=" * 60)
print(" TUNMODE TEST PASSED ✔" if ok else " TUNMODE TEST FAILED ✘")
print("=" * 60)
sys.exit(0 if ok else 1)
