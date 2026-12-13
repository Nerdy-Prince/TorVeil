"""Privileged helper for tunnel mode — invoked via pkexec.

This module is deliberately tiny and auditable: it is the *only* code that
runs with root.  It builds the nftables ruleset through
:mod:`torveil.nftrules` (shared with the unprivileged code, so the two can
never drift), applies it atomically, and exits.

Usage (usually through pkexec, not directly):

    python3 -m torveil.tunnelctl apply  --trans 9040 --dns 5399 [--cgroup ...]
    python3 -m torveil.tunnelctl supervise --app-pid N --trans ... 
    python3 -m torveil.tunnelctl revert
    python3 -m torveil.tunnelctl status

Safety rules baked in here:
* Refuses every table except ``inet torveil`` — it never touches the user's
  own firewall.
* Builds the ruleset in Python and feeds it to ``nft -f -`` on stdin, so no
  writable file is ever parsed as root.
* On any nft error the partial table is deleted before returning, so a failed
  apply can never leave the machine half-tunnelled.
* ``supervise`` applies the rules and then *detaches* a tiny root monitor that
  reverts them the moment the app (or Tor) dies — even on a crash or
  ``SIGKILL``.  Without this, killing the GUI would leave the machine
  black-holed, because the in-app watchdog dies with the app.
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


def _supervisor_pid_file(state_dir: str | None) -> Path:
    return _state_file(state_dir).with_name("tunnel_supervisor.pid")


def _stop_file(state_dir: str | None) -> Path:
    return _state_file(state_dir).with_name("tunnel_stop")


def _kill_supervisor(state_dir: str | None) -> None:
    """Ask any armed root monitor to stand down and wait briefly for it."""
    import signal
    import time
    # The stop file is the race-free signal: the monitor checks it every tick
    # before it would ever self-heal, so a normal Disconnect can never be
    # "undone" by a monitor re-applying the ruleset.
    try:
        _stop_file(state_dir).write_text("1")
    except OSError:
        pass
    pf = _supervisor_pid_file(state_dir)
    try:
        pid = int(pf.read_text().strip())
    except (OSError, ValueError):
        pid = 0
    if pid > 1:
        try:
            os.kill(pid, signal.SIGTERM)
        except OSError:
            pass
        for _ in range(30):
            if not _pid_alive(pid):
                break
            time.sleep(0.1)
    try:
        pf.unlink()
    except OSError:
        pass


def _pid_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
        return True
    except OSError as e:
        # EPERM means it exists but is owned by another user (our root monitor).
        return e.errno == 1


def _start_time(pid: int) -> str:
    """Read field 22 (starttime) of /proc/<pid>/stat, to defeat PID reuse."""
    try:
        raw = Path(f"/proc/{pid}/stat").read_text()
        return raw.rsplit(")", 1)[1].split()[19]
    except (OSError, IndexError):
        return ""


def run_monitor(*, uid: int, trans: int, dns: int, cgroup: str,
                virtual_net: str, kill_switch: bool, state_dir: str | None,
                app_pid: int, tor_pid: int = 0,
                stop_event=None) -> int:
    """Watch the tunnel and revert it the moment it is no longer wanted.

    Used both by the detached one-shot supervisor (:func:`supervise`) and by
    the long-lived :mod:`torveil.helperd` root daemon.  It blocks until one of
    these happens, then deletes our table and state files:

    * *stop_event* is set (the daemon was told to stand down),
    * the stop file appears / the app pid dies / the app pid is reused,
    * Tor's pid dies.

    While it runs it also re-asserts the table if something else removes it
    (another VPN, ``nft flush ruleset``); it only ever touches its own
    ``inet torveil`` table.
    """
    pidfile = _supervisor_pid_file(state_dir)
    try:
        pidfile.parent.mkdir(parents=True, exist_ok=True)
        pidfile.write_text(str(os.getpid()))
        if uid:
            os.chown(pidfile, uid, uid)
    except OSError:
        pass

    try:
        rules = nftrules.build_rules(
            trans_port=trans, dns_port=dns, cgroup=cgroup,
            virtual_net=virtual_net, uid=uid, kill_switch=kill_switch)
    except Exception:
        rules = ""

    stop_file = _stop_file(state_dir)
    import time
    app_start = _start_time(app_pid)
    while True:
        if stop_event is not None:
            if stop_event.wait(1.0):
                break
        else:
            time.sleep(1.0)
        if stop_file.exists():
            break
        if not _pid_alive(app_pid):
            break
        # PID-reuse guard: if the start time changed, it is not our app.
        if app_start and _start_time(app_pid) != app_start:
            break
        if tor_pid and not _pid_alive(tor_pid):
            break
        if rules:
            p = _nft(["list", "table", "inet", TABLE])
            if p.returncode != 0:
                _nft(["-f", "-"], stdin=rules)

    _nft(["delete", "table", "inet", TABLE])
    for f in (_state_file(state_dir), pidfile, stop_file):
        try:
            f.unlink()
        except OSError:
            pass
    return 0


def supervise(*, uid: int, trans: int, dns: int, cgroup: str, virtual_net: str,
              kill_switch: bool, state_dir: str | None, app_pid: int,
              tor_pid: int = 0) -> int:
    """Apply the rules, then leave a detached root monitor behind.

    The monitor reverts the table (and removes the state files) as soon as the
    app process — or Tor — goes away.  It is started with a double-fork so the
    ``pkexec`` caller returns immediately while the monitor keeps running as
    root, independent of the app's session.
    """
    if os.geteuid() != 0:
        print("supervise requires root", file=sys.stderr)
        return 1

    rc = apply(uid=uid, trans=trans, dns=dns, cgroup=cgroup,
               virtual_net=virtual_net, kill_switch=kill_switch,
               state_dir=state_dir)
    if rc != 0:
        return rc

    # Replace any monitor from a previous Apply/Connect (avoid leaking one
    # root process per connect cycle).  Then clear the stop file so the new
    # monitor does not immediately think it was told to quit.
    _kill_supervisor(state_dir)
    try:
        _stop_file(state_dir).unlink()
    except OSError:
        pass

    # Detach a monitor.  First fork returns to pkexec; the grandchild is
    # reparented to init and is not killed when the app goes away.
    try:
        pid = os.fork()
        if pid > 0:
            print("tunnel applied; supervisor armed")
            return 0
        os.setsid()
        if os.fork() > 0:
            os._exit(0)
        # Grandchild: become the monitor, then close every inherited fd.
        devnull = os.open(os.devnull, os.O_RDWR)
        os.dup2(devnull, 0)
        os.dup2(devnull, 1)
        os.dup2(devnull, 2)
        for fd in (3, 4, 5):
            try:
                os.close(fd)
            except OSError:
                pass
    except OSError as e:
        print(f"warning: could not detach supervisor: {e}", file=sys.stderr)
        return 0

    return run_monitor(uid=uid, trans=trans, dns=dns, cgroup=cgroup,
                       virtual_net=virtual_net, kill_switch=kill_switch,
                       state_dir=state_dir, app_pid=app_pid, tor_pid=tor_pid)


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
    if not cgroup:
        # Fail closed: without Tor's cgroup the loop-prevention rule would have
        # to exempt the whole user, i.e. leak everything.  Never do that.
        print("refusing to apply: Tor's cgroup is unknown", file=sys.stderr)
        return 4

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
    # Stand any supervisor down *first* (via a stop file + SIGTERM) so it can
    # never re-apply the table we are about to delete.
    _kill_supervisor(state_dir)
    _nft(["delete", "table", "inet", TABLE])
    sf = _state_file(state_dir)
    for f in (sf, _supervisor_pid_file(state_dir), _stop_file(state_dir)):
        try:
            f.unlink()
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

    s = sub.add_parser("supervise")
    s.add_argument("--uid", type=int, default=os.getuid())
    s.add_argument("--trans", type=int, default=9040)
    s.add_argument("--dns", type=int, default=5399)
    s.add_argument("--cgroup", type=str, default="")
    s.add_argument("--virtual-net", type=str, default="10.192.0.0/10")
    s.add_argument("--state-dir", type=str, default=None)
    s.add_argument("--kill-switch", action="store_true")
    s.add_argument("--app-pid", type=int, required=True)
    s.add_argument("--tor-pid", type=int, default=0)

    r = sub.add_parser("revert")
    r.add_argument("--state-dir", type=str, default=None)
    r.add_argument("--uid", type=int, default=0)

    sub.add_parser("status")

    args = ap.parse_args(argv)
    if args.cmd == "apply":
        return apply(uid=args.uid, trans=args.trans, dns=args.dns,
                     cgroup=args.cgroup, virtual_net=args.virtual_net,
                     kill_switch=args.kill_switch, state_dir=args.state_dir)
    if args.cmd == "supervise":
        return supervise(uid=args.uid, trans=args.trans, dns=args.dns,
                         cgroup=args.cgroup, virtual_net=args.virtual_net,
                         kill_switch=args.kill_switch, state_dir=args.state_dir,
                         app_pid=args.app_pid, tor_pid=args.tor_pid)
    if args.cmd == "revert":
        return revert(state_dir=args.state_dir, uid=args.uid)
    return status()


if __name__ == "__main__":
    sys.exit(main())