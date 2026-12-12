#!/usr/bin/env python3
"""End-to-end proof that tunnel mode actually routes the whole system.

Runs unprivileged.  Tor is started in a systemd scope (so the cgroup rule can
match it), then the ruleset is applied through the same pkexec path the GUI
uses, then three independent things are checked with **no proxy configured at
all**:

  1. DNS resolution now comes from Tor, not the router/ISP.
  2. A plain HTTPS request exits at a Tor node (check.torproject.org).
  3. A request to a raw IP (no DNS involved) also exits via Tor.

Finally everything is reverted and normal networking is re-verified.
"""

from __future__ import annotations

import subprocess
import sys
import time

from torveil import config, verify
from torveil.tor_manager import TorManager
from torveil.tunnel import TunnelManager


def sh(args, timeout=40):
    try:
        p = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
        return p.returncode, (p.stdout + p.stderr).strip()
    except (OSError, subprocess.SubprocessError) as e:
        return 1, str(e)


def dns_answer(host="check.torproject.org"):
    rc, out = sh(["getent", "ahostsv4", host], timeout=25)
    ips = [l.split()[0] for l in out.splitlines() if l.strip()]
    return ips[0] if ips else ""


def main():
    ok_all = True
    print("=" * 64)
    print(" TorVeil tunnel end-to-end test")
    print("=" * 64)

    print(f" dns port   : {config.free_udp_port()} (free)")
    direct_before = verify.direct_ip()
    print(f" direct ip  : {direct_before or 'unknown'}")

    tor = TorManager()
    ok, msg = tor.start(transparent=True, use_scope=True)
    print(f"[start] {msg}")
    if not ok:
        return 1
    try:
        print(f"[cgroup] {tor.tor_cgroup or '(none)'}")
        if not tor.wait_bootstrapped(timeout=180):
            print("[FAIL ] bootstrap")
            return 1
        print(f"[ OK  ] bootstrapped, DNS port {tor.dns_port}")

        tun = TunnelManager(tor_pid=tor.tor_pid, dns_port=tor.dns_port)
        print("[apply] asking for admin rights via pkexec…")
        ok, msg = tun.apply()
        print(f"[apply] {msg}")
        if not ok:
            return 1
        time.sleep(2)

        rc, tables = sh(["nft", "list", "tables"], timeout=30)
        print(f"[table] {'inet torveil present' if 'torveil' in tables else 'MISSING'}")

        # --- 1. DNS goes through Tor (a Tor-exit A record, not the ISP's) ---
        ip = dns_answer()
        print(f"[ dns ] {ip or 'NO ANSWER'}")
        if not ip:
            ok_all = False
        elif ip.startswith(("10.", "192.168.", "172.16.")):
            print(f"[FAIL ] DNS still answered locally ({ip}) — leaking")
            ok_all = False
        else:
            print("[ OK  ] DNS resolved outside the local network")

        # --- 2. plain HTTPS, proxy env scrubbed -----------------------------
        v = verify.check_tunnel(timeout=40)
        print(f"[check] via_tunnel={v.via_proxy} is_tor={v.is_tor} ip={v.ip}")
        print(f"        {v.detail}")
        ok_all &= v.ok
        ok_all &= bool(v.ip) and v.ip != direct_before

        # --- 3. raw IP, no DNS at all --------------------------------------
        rc, out = sh(["curl", "-4", "-sS", "--max-time", "35",
                      "https://1.1.1.1/cdn-cgi/trace"], timeout=45)
        loc = [l for l in out.splitlines() if l.startswith(("ip=", "loc="))]
        print(f"[ ip  ] {', '.join(loc) or out[:80]}")
        if "loc=T1" not in out:
            print("[FAIL ] raw-IP request did not exit through Tor")
            ok_all = False
        else:
            print("[ OK  ] raw-IP request exits through Tor")
    finally:
        print("[revert] removing firewall rules…")
        rc, msg = TunnelManager(tor_pid=tor.tor_pid).revert()
        print(f"[revert] {msg}")
        time.sleep(1)
        rc, tables = sh(["nft", "list", "tables"], timeout=30)
        print(f"[table] {'STILL PRESENT' if 'torveil' in tables else 'removed'}")
        ok_all &= "torveil" not in tables
        print("[stop  ] stopping Tor…")
        tor.stop()

    print("[final ] normal networking:",
          verify.direct_ip() or "UNREACHABLE")
    print("=" * 64)
    print(" TUNNEL TEST PASSED ✔" if ok_all else " TUNNEL TEST FAILED ✘")
    print("=" * 64)
    return 0 if ok_all else 1


if __name__ == "__main__":
    sys.exit(main())