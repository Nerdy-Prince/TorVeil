"""Privileged helper for tunnel mode — invoked via pkexec.

This module is deliberately tiny and auditable: it is the *only* code that
runs with root.  It builds the nftables ruleset through
:mod:`torveil.nftrules` (shared with the unprivileged code, so the two can
never drift), applies it atomically, and exits.

Usage (usually through pkexec, not directly):

    python3 -m torveil.tunnelctl apply  --trans 9040 --dns 5399 [--cgroup ...]
    python3 -m torveil.tunnelctl revert
    python3 -m torveil.tunnelctl status

Safety rules baked in here:
* Refuses every table except ``inet torveil`` — it never touches the user's
  own firewall.
* Builds the ruleset in Python and feeds it to ``nft -f -`` on stdin, so no
  writable file is ever parsed as root.
* On any nft error the partial table is deleted before returning, so a failed
  apply can never leave the machine half-tunnelled.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from torveil import nftrules  # noqa: E402

TABLE = nftrules.TABLE


def _state_file(state_dir: str | None) -> Path:
    base = Path(state_dir) if state_dir else Path(
        os.environ.get("TORVEIL_STATE_DIR", Path.home() / ".local/state/torveil"))
    return base / "tunnel_state.json"


def _nft(args: list[str], stdin: str | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(["nft", *args], input=stdin,
                          capture_output=True, text=True)


def apply(*, uid: int, trans: int, dns: int, cgroup: str, virtual_net: str,
          kill_switch: bool, state_dir: str | None) -> int:
    if os.geteuid() != 0:
        print("apply requires root", file=sys.stderr)
        return 1
    if not nftrules_available():
        print("nft (nftables) is not installed", file=sys.stderr)
        return 2

    rules = nftrules.build_rules(
        trans_port=trans, dns_port=dns, cgroup=cgroup,
        virtual_net=virtual_net, uid=uid, kill_switch=kill_switch)

    # Own table only; replacing it wholesale makes apply idempotent.
    _nft(["delete", "table", "inet", TABLE])
    p = _nft(["-f", "-"], stdin=rules)
    if p.returncode != 0:
        _nft(["delete", "table", "inet", TABLE])
        print(p.stderr.strip() or "nft failed", file=sys.stderr)
        return 3

    sf = _state_file(state_dir)
    try:
        sf.parent.mkdir(parents=True, exist_ok=True)
        sf.write_text(json.dumps({
            "backend": "nft", "tor_uid": uid, "trans_port": trans,
            "dns_port": dns, "tor_cgroup": cgroup,
            "virtual_net": virtual_net, "kill_switch": kill_switch,
            "elevated": True,
        }, indent=2))
        # The file was written as root inside the user's home; hand it back so
        # the unprivileged UI can read and delete it.
        if uid:
            os.chown(sf, uid, uid)
    except OSError as e:
        print(f"warning: could not write state file: {e}", file=sys.stderr)

    print("tunnel applied")
    return 0


def revert(*, state_dir: str | None = None, uid: int = 0) -> int:
    if os.geteuid() != 0:
        print("revert requires root", file=sys.stderr)
        return 1
    _nft(["delete", "table", "inet", TABLE])
    sf = _state_file(state_dir)
    try:
        sf.unlink()
    except OSError:
        pass
    print("tunnel reverted")
    return 0


def status() -> int:
    if not nftrules_available():
        print("nft (nftables) is not installed")
        return 2
    p = _nft(["list", "table", "inet", TABLE])
    if p.returncode == 0:
        print("active")
        print(p.stdout)
        return 0
    print("inactive")
    return 1


def nftrules_available() -> bool:
    from shutil import which
    return which("nft") is not None


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="torveil.tunnelctl")
    sub = ap.add_subparsers(dest="cmd", required=True)

    a = sub.add_parser("apply")
    a.add_argument("--uid", type=int, default=os.getuid())
    a.add_argument("--trans", type=int, default=9040)
    a.add_argument("--dns", type=int, default=5399)
    a.add_argument("--cgroup", type=str, default="")
    a.add_argument("--virtual-net", type=str, default="10.192.0.0/10")
    a.add_argument("--state-dir", type=str, default=None)
    a.add_argument("--kill-switch", action="store_true")

    r = sub.add_parser("revert")
    r.add_argument("--state-dir", type=str, default=None)
    r.add_argument("--uid", type=int, default=0)

    sub.add_parser("status")

    args = ap.parse_args(argv)
    if args.cmd == "apply":
        return apply(uid=args.uid, trans=args.trans, dns=args.dns,
                     cgroup=args.cgroup, virtual_net=args.virtual_net,
                     kill_switch=args.kill_switch, state_dir=args.state_dir)
    if args.cmd == "revert":
        return revert(state_dir=args.state_dir, uid=args.uid)
    return status()


if __name__ == "__main__":
    sys.exit(main())