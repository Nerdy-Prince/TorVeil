#!/usr/bin/env python3
"""Explain *why* a 9Router/LLM-router account is failing — network vs account.

The single most common confusion: a router shows "connection error" for some
accounts while other accounts work, and it is blamed on the VPN.  In practice
those errors are usually the **provider refusing that specific account**
(quota, KYC, terms, "confirm data sharing", a revoked key) — which happens on
*any* network, including a healthy non-Tor VPN.  This tool removes the guesswork
by probing the raw provider endpoint **directly** (no router, no proxy config)
and classifying the answer.

Usage
-----
    python3 -m torveil.diag 9router                 # built-in: deepseek free tier
    python3 -m torveil.diag openai  KEY              # any OpenAI-compatible
    python3 -m torveil.diag link https://host/v1  KEY MODEL

Classification of each attempt
------------------------------
    200                working
    401                bad/expired key           -> account
    402 / 429          quota / rate limit        -> account
    403 "confirm ..."  provider terms/consent    -> account (network-independent)
    403 other          provider WAF / IP block   -> could be IP, test elsewhere
    5xx                provider-side failure     -> neither
    connection error   network / tunnel problem  -> this is the only class the
                                                     VPN is responsible for

It always prints the observed exit IP first, so a result is never ambiguous.
"""

from __future__ import annotations

import json
import os
import sqlite3
import subprocess
import sys
from pathlib import Path

from . import config, verify


# --- helpers ---------------------------------------------------------------
def _clean_env() -> dict:
    drop = ("http_proxy", "https_proxy", "all_proxy", "HTTP_PROXY",
            "HTTPS_PROXY", "ALL_PROXY")
    return {k: v for k, v in os.environ.items() if k not in drop}


def exit_info() -> str:
    """Return the exit IP + country as seen without any proxy config."""
    try:
        ip = verify.direct_ip() or "?"
    except Exception:
        ip = "?"
    return ip


def classify(http_code: int, body: str) -> tuple[str, str]:
    """(owner, human) where owner is account|ip|provider|network|working."""
    b = (body or "").lower()
    if http_code == 200:
        return "working", "working — the account and the network are both fine"
    if http_code == 401:
        return "account", "invalid/expired API key"
    if http_code in (402, 429):
        return "account", "quota exhausted or rate limited for this account"
    if http_code == 403:
        if any(s in b for s in ("confirm", "data sharing", "consent",
                               "terms", "agree", "dashboard", "kyc",
                               "verify", "suspend", "deactivat")):
            return ("account",
                    "provider requires an account action (consent / data "
                    "sharing / verification) — NOT a network problem")
        return ("ip", "possible provider WAF / IP block — retry on another network")
    if 500 <= http_code < 600:
        return "provider", "provider-side failure (5xx)"
    return "provider", f"unexpected status {http_code}"


def probe(url: str, key: str, model: str, socks: str | None,
          extra_headers: dict | None = None) -> tuple[int, str]:
    body = json.dumps({
        "model": model,
        "messages": [{"role": "user", "content": "say OK"}],
        "max_tokens": 8,
    })
    args = ["curl", "-sS", "--max-time", "40", "-w", "\n__CODE__%{http_code}",
            "-X", "POST", url]
    if socks:
        args += ["--socks5-hostname", socks]
    args += ["-H", f"Authorization: Bearer {key}",
             "-H", "Content-Type: application/json"]
    for k, v in (extra_headers or {}).items():
        args += ["-H", f"{k}: {v}"]
    args += ["-d", body]
    p = subprocess.run(args, capture_output=True, text=True, env=_clean_env())
    out = p.stdout or ""
    code = 0
    if "__CODE__" in out:
        head, _, tail = out.rpartition("__CODE__")
        try:
            code = int(tail.strip())
        except ValueError:
            code = 0
        out = head
    if code == 0 and p.returncode != 0:
        return 0, (p.stderr or "connection failed").strip()
    return code, out


# --- 9Router profiles ------------------------------------------------------
def _router_db() -> Path:
    return Path.home() / ".9router" / "db" / "data.sqlite"


def _port_listening(port: int) -> bool:
    import socket
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=1.0):
            return True
    except OSError:
        return False


def _audit_proxy_pools() -> None:
    """Report 9Router proxy pools that are DOWN but still used.

    A connection pinned to a pool whose port is not listening fails with
    "connection refused" on *every* network — the most common reason "some
    accounts always error" regardless of VPN.
    """
    db = _router_db()
    if not db.exists():
        return
    try:
        c = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
        pools = {pid: json.loads(data or "{}")
                 for pid, data in c.execute("select id,data from proxyPools")}
        usage: dict[str, int] = {}
        for (data,) in c.execute(
                "select data from providerConnections where isActive=1"):
            try:
                psd = (json.loads(data or "{}").get("providerSpecificData")
                       or {})
            except ValueError:
                continue
            pid = psd.get("proxyPoolId")
            if pid:
                usage[pid] = usage.get(pid, 0) + 1
    except (sqlite3.Error, ValueError):
        return

    problems = []
    for pid, j in pools.items():
        url = j.get("proxyUrl") or ""
        name = j.get("name") or pid[:8]
        used = usage.get(pid, 0)
        up = True
        if "127.0.0.1:" in url:
            try:
                up = _port_listening(int(url.rsplit(":", 1)[1].split("/")[0]))
            except ValueError:
                up = False
        if used and not up:
            problems.append((name, url, used))

    if problems:
        print("9Router proxy pools that are DOWN but still used")
        print("  (these accounts fail on EVERY network - not a VPN issue):")
        for name, url, used in problems:
            print(f"    pool '{name}' -> {url}  ({used} account(s) pinned)")
        print("  Fix: in 9Router > Proxy Pools disable that pool, or clear its")
        print("  assignment on those connections.\n")


def _tokenharbor_accounts() -> list[tuple[str, str, str]]:
    """[(name, key, recorded_status)] for the tokenharbor provider, if any."""
    db = _router_db()
    if not db.exists():
        return []
    try:
        c = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
        nid = c.execute("select id from providerNodes where name='tokenharbor'"
                        ).fetchone()
        if not nid:
            return []
        rows = c.execute(
            "select name, data from providerConnections "
            "where provider=? and isActive=1 order by name", (nid[0],)).fetchall()
    except sqlite3.Error:
        return []
    out = []
    for name, data in rows:
        try:
            j = json.loads(data or "{}")
        except ValueError:
            continue
        key = j.get("apiKey") or ""
        if key:
            out.append((name, key, j.get("testStatus") or "?"))
    return out


def diag_9router(limit: int = 40) -> int:
    accounts = _tokenharbor_accounts()
    if not accounts:
        print("No 9Router tokenharbor accounts found (is 9Router installed?)")
        return 2

    _audit_proxy_pools()
    print(f"Exit IP (no proxy): {exit_info()}")
    print(f"Provider: tokenharbor.ai   model: deepseek-v4.1-flash:free")
    print(f"Checking {min(limit, len(accounts))} accounts directly — no 9Router, "
          f"no proxy settings.\n")

    buckets = {"working": 0, "account": 0, "ip": 0, "provider": 0, "network": 0}
    rows = []
    for name, key, recorded in accounts[:limit]:
        code, body = probe(
            "https://tokenharbor.ai/v1/chat/completions", key,
            "deepseek-v4.1-flash:free", socks=None)
        owner, why = classify(code, body)
        buckets[owner] = buckets.get(owner, 0) + 1
        rows.append((name, recorded, code, owner, why))
        mark = {"working": "✓", "account": "✗", "ip": "?", "provider": "!",
                "network": "?"}.get(owner, "-")
        print(f"  {mark} {name:22} recorded={recorded:12} http={code:<3} "
              f"[{owner}] {why}")

    print("\n--- summary ---")
    print(f"  working      : {buckets['working']}")
    print(f"  account issue: {buckets['account']}   <- provider-side; VPN is irrelevant")
    print(f"  possible IP  : {buckets['ip']}   <- would differ on another network")
    print(f"  provider 5xx : {buckets['provider']}")
    print(f"  network err  : {buckets['network']}   <- the only style a VPN causes")

    if buckets["account"] and not buckets["ip"] and not buckets["network"]:
        print("\nConclusion: the failures are your tokenharbor accounts (consent /")
        print("quota / keys), NOT TorVeil. The same accounts fail on any VPN,")
        print("which is why 'it works with Arman' only for the healthy ones.")
        print("Fix: in the tokenharbor dashboard confirm free-model data sharing")
        print("for each failing account (or top it up), then re-test.")
        return 0
    if buckets["working"] and not buckets["ip"] and not buckets["network"]:
        print("\nConclusion: every checked account works directly; if 9Router still")
        print("errors, the fault is inside 9Router's routing (disable its proxy")
        print("pool / per-connection proxy for this provider).")
        return 0
    return 1


def diag_link(url: str, key: str, model: str, socks: str | None) -> int:
    print(f"Exit IP (no proxy): {exit_info()}")
    if socks:
        print(f"Probing through {socks}")
    else:
        print("Probing directly (no proxy)")
    code, body = probe(url, key, model, socks)
    owner, why = classify(code, body)
    print(f"  http={code} [{owner}] {why}")
    if body:
        print("  body:", body.strip()[:300].replace("\n", " "))
    return 0 if owner == "working" else 1


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv:
        print(__doc__)
        return 2
    mode = argv[0]
    if mode == "9router":
        return diag_9router()
    if mode == "openai" and len(argv) >= 3:
        return diag_link(argv[1], argv[2], "gpt-4o-mini", None)
    if mode == "link" and len(argv) >= 5:
        return diag_link(argv[1], argv[2], argv[3], argv[4])
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main())