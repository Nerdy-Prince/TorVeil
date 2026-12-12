"""Privileged helper that makes *browsers* honour the Tor proxy.

Why this exists
---------------
On many non-GNOME desktops (XFCE/Xubuntu included) Chromium and Firefox do
**not** read ``org.gnome.system.proxy`` — GLib hands them ``direct://`` even
while ``mode=manual`` is set, so the user sees "Connected" in TorVeil and then
browses the clear web.  That is the single most common "it doesn't work"
report for proxy-only Tor tools.

The reliable, per-browser lever is the vendor policy file, which both engines
read regardless of desktop:

* Chromium/Chrome — ``/etc/opt/chrome/policies/managed/*.json``
                    (and ``/etc/chromium/policies/managed/``)
* Firefox         — ``/etc/firefox/policies/policies.json``

This helper is the only code that runs as root for proxy mode.  It writes one
clearly-named file per browser, merges into an existing Firefox policy file
instead of clobbering it, and can always remove exactly what it wrote.

Usage (through pkexec):

    python3 -m torveil.policyctl on  --host 127.0.0.1 --port 8118 --socks 9050
    python3 -m torveil.policyctl off
    python3 -m torveil.policyctl status
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

CHROME_POLICY_DIRS = (
    Path("/etc/opt/chrome/policies/managed"),
    Path("/etc/chromium/policies/managed"),
    Path("/etc/opt/edge/policies/managed"),
)
CHROME_POLICY_FILE = "torveil-proxy.json"

FIREFOX_POLICY_DIR = Path("/etc/firefox/policies")
FIREFOX_POLICY_FILE = "policies.json"

# Firefox installed from the Snap Store (the default on Ubuntu) ignores
# /etc/firefox and reads its policy from the *snap's* distribution folder.
SNAP_FIREFOX_POLICY_DIRS = (
    Path("/var/snap/firefox/current/distribution"),
    Path("/snap/firefox/current/distribution"),
)

# Marker so we only ever touch our own content inside Firefox's shared file.
FIREFOX_KEY = "Proxy"


def chrome_policy(host: str, port: int) -> dict:
    return {
        "ProxySettings": {
            "ProxyMode": "fixed_servers",
            "ProxyServer": f"http://{host}:{port}",
            "ProxyBypassList": "localhost,127.0.0.1,::1,"
                               "10.0.0.0/8,172.16.0.0/12,192.168.0.0/16",
        },
        # Never let Chrome fall back to a direct connection.
        "ProxySettingsEnforced": True,
    }


def firefox_proxy(host: str, port: int, socks: int) -> dict:
    return {
        "Mode": "manual",
        "HTTPProxy": f"{host}:{port}",
        "SSLProxy": f"{host}:{port}",
        "FTPProxy": f"{host}:{port}",
        "SOCKSProxy": f"{host}:{socks}",
        "SOCKSVersion": 5,
        "NoProxy": "localhost, 127.0.0.1, ::1, 10.0.0.0/8, "
                   "172.16.0.0/12, 192.168.0.0/16",
        "UseProxyForDNS": True,
        "Locked": True,
    }


def _write_json(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".torveil-tmp")
    tmp.write_text(json.dumps(data, indent=2) + "\n")
    os.replace(tmp, path)


def enable(host: str, port: int, socks: int) -> int:
    if os.geteuid() != 0:
        print("policyctl on requires root", file=sys.stderr)
        return 1

    written = []
    for d in CHROME_POLICY_DIRS:
        # Only configure browsers that are actually installed.
        brand = d.parent.parent.name  # chrome | chromium | edge
        if not any(Path(p).exists() for p in
                   (f"/opt/google/{brand}", f"/usr/bin/{brand}",
                    f"/etc/{brand}")):
            continue
        if brand == "chrome" and not Path("/opt/google/chrome").exists():
            continue
        target = d / CHROME_POLICY_FILE
        try:
            _write_json(target, chrome_policy(host, port))
            written.append(str(target))
        except OSError as e:
            print(f"warning: {target}: {e}", file=sys.stderr)

    if Path("/usr/lib/firefox").exists() or Path("/usr/bin/firefox").exists():
        # Debian/Ubuntu packaged Firefox.
        target = FIREFOX_POLICY_DIR / FIREFOX_POLICY_FILE
        data = {}
        if target.exists():
            try:
                data = json.loads(target.read_text() or "{}")
            except (OSError, json.JSONDecodeError):
                data = {}
        policies = data.setdefault("policies", {})
        policies[FIREFOX_KEY] = firefox_proxy(host, port, socks)
        try:
            _write_json(target, data)
            written.append(str(target))
        except OSError as e:
            print(f"warning: {target}: {e}", file=sys.stderr)

    # Snap-packaged Firefox keeps its own, separate policy tree.
    for d in SNAP_FIREFOX_POLICY_DIRS:
        # /var/snap/firefox/current exists iff the snap is installed; the
        # distribution/ subfolder often does not exist yet and Firefox will
        # read it once we create it.
        if not d.parent.exists():
            continue
        target = d / FIREFOX_POLICY_FILE
        data = {}
        if target.exists():
            try:
                data = json.loads(target.read_text() or "{}")
            except (OSError, json.JSONDecodeError):
                data = {}
        policies = data.setdefault("policies", {})
        policies[FIREFOX_KEY] = firefox_proxy(host, port, socks)
        try:
            _write_json(target, data)
            written.append(str(target))
        except OSError as e:
            print(f"warning: {target}: {e}", file=sys.stderr)

    print("browser policy applied: " + (", ".join(written) or "no browser found"))
    return 0 if written else 4


def disable() -> int:
    if os.geteuid() != 0:
        print("policyctl off requires root", file=sys.stderr)
        return 1

    removed = []
    for d in CHROME_POLICY_DIRS:
        target = d / CHROME_POLICY_FILE
        try:
            target.unlink()
            removed.append(str(target))
        except OSError:
            pass

    target = FIREFOX_POLICY_DIR / FIREFOX_POLICY_FILE
    candidates = [target, *[d / FIREFOX_POLICY_FILE
                            for d in SNAP_FIREFOX_POLICY_DIRS]]
    for target in candidates:
        if not target.exists():
            continue
        try:
            data = json.loads(target.read_text() or "{}")
        except (OSError, json.JSONDecodeError):
            data = None
        if isinstance(data, dict):
            policies = data.get("policies")
            if isinstance(policies, dict) and FIREFOX_KEY in policies:
                del policies[FIREFOX_KEY]
                try:
                    if policies:
                        _write_json(target, data)
                    else:
                        target.unlink()
                    removed.append(str(target))
                except OSError:
                    pass

    print("browser policy removed: " + (", ".join(removed) or "nothing to remove"))
    return 0


def status() -> int:
    found = []
    for d in CHROME_POLICY_DIRS:
        t = d / CHROME_POLICY_FILE
        if t.exists():
            found.append(str(t))
    candidates = [FIREFOX_POLICY_DIR / FIREFOX_POLICY_FILE,
                  *[d / FIREFOX_POLICY_FILE for d in SNAP_FIREFOX_POLICY_DIRS]]
    for f in candidates:
        try:
            data = json.loads(f.read_text())
            if FIREFOX_KEY in data.get("policies", {}):
                found.append(str(f))
        except (OSError, json.JSONDecodeError, AttributeError):
            pass
    print("active" if found else "inactive")
    for f in found:
        print(f)
    return 0 if found else 1


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="torveil.policyctl")
    sub = ap.add_subparsers(dest="cmd", required=True)

    on = sub.add_parser("on")
    on.add_argument("--host", default="127.0.0.1")
    on.add_argument("--port", type=int, default=8118)
    on.add_argument("--socks", type=int, default=9050)

    sub.add_parser("off")
    sub.add_parser("status")

    args = ap.parse_args(argv)
    if args.cmd == "on":
        return enable(args.host, args.port, args.socks)
    if args.cmd == "off":
        return disable()
    return status()


if __name__ == "__main__":
    sys.exit(main())