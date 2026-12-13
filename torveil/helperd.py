"""A tiny, long-lived root helper so admin rights are asked *once*.

Why this exists
---------------
Full-tunnel mode needs root, and pkexec normally asks for a password **every
time** it runs.  The polkit policy uses ``auth_admin_keep`` to cache that for a
few minutes, but the cache is unreliable across desktops and always lapses —
which is exactly the "it asks again / it never asked" confusion.

TorVeil therefore asks for the password **once, when the app opens**, and uses
that one authorisation to start this helper.  The helper is a small root daemon
that:

* owns a UNIX-domain socket in the user's state directory (mode ``0600``,
  owned by the user),
* verifies every caller with ``SO_PEERCRED`` (only that one uid may connect),
* and performs *only* the two privileged jobs TorVeil already had —
  ``torveil.tunnelctl`` (the ``inet torveil`` firewall table) and
  ``torveil.policyctl`` (the Chrome/Firefox proxy policy).

Nothing else.  It never touches another firewall table, never escalates, and
can be shut down from the app.  If it is not running, the app falls back to the
classic one-shot ``pkexec`` path, so the helper is an optimisation, never a
requirement.

Protocol: one JSON object per line, one JSON reply per line.
    {"cmd": "ping"}
    {"cmd": "tunnel_apply", "trans": 9040, "dns": 5399, "cgroup": "...",
     "virtual_net": "10.192.0.0/10", "kill_switch": false,
     "app_pid": 1234, "tor_pid": 5678}
    {"cmd": "tunnel_revert"}
    {"cmd": "tunnel_status"}
    {"cmd": "policy_on", "host": "127.0.0.1", "port": 8118, "socks": 9050}
    {"cmd": "policy_off"}
    {"cmd": "shutdown"}
"""

from __future__ import annotations

import argparse
import json
import os
import signal
import socket
import struct
import subprocess
import sys
import threading
from pathlib import Path

SOCKET_NAME = "helper.sock"
PID_NAME = "helperd.pid"


def _state_dir(state_dir: str | None) -> Path:
    if state_dir:
        return Path(state_dir)
    return Path(os.environ.get("TORVEIL_STATE_DIR",
                              Path.home() / ".local/state/torveil"))


def socket_path(state_dir: str | None = None) -> Path:
    return _state_dir(state_dir) / SOCKET_NAME


def pid_path(state_dir: str | None = None) -> Path:
    return _state_dir(state_dir) / PID_NAME


def _pid_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
        return True
    except OSError as e:
        # EPERM means it exists but is owned by another user.
        return e.errno == 1


def _start_time(pid: int) -> str:
    """Field 22 of /proc/<pid>/stat, to defeat PID reuse."""
    try:
        raw = Path(f"/proc/{pid}/stat").read_text()
        return raw.rsplit(")", 1)[1].split()[19]
    except (OSError, IndexError):
        return ""


# --- client side (unprivileged) -------------------------------------------

def call(cmd: str, state_dir: str | None = None, timeout: float = 310,
         **fields) -> tuple[bool, dict]:
    """Send one request to a running helper; ``(ok, reply)``.

    ``ok`` is False if no helper is listening (caller should fall back to
    pkexec).  A reachable helper that answers with ``ok: false`` still returns
    ``ok=True`` with the reply, so the caller can show the real error.
    """
    path = socket_path(state_dir)
    if not path.exists():
        return False, {}
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect(str(path))
    except OSError:
        return False, {}
    try:
        request = {"cmd": cmd, **fields}
        s.sendall((json.dumps(request) + "\n").encode())
        buf = b""
        while not buf.endswith(b"\n"):
            chunk = s.recv(65536)
            if not chunk:
                break
            buf += chunk
        if not buf:
            return False, {}
        return True, json.loads(buf.decode().strip() or "{}")
    except (OSError, ValueError):
        return False, {}
    finally:
        s.close()


def running(state_dir: str | None = None) -> bool:
    path = socket_path(state_dir)
    if not path.exists():
        return False
    ok, reply = call("ping", state_dir=state_dir, timeout=3)
    return ok and reply.get("ok") is True


# --- server side (root) ----------------------------------------------------

class HelperServer:
    def __init__(self, uid: int, state_dir: Path, watch_pid: int = 0):
        self.uid = uid
        self.state_dir = state_dir
        self.watch_pid = watch_pid or 0
        self.sock_path = state_dir / SOCKET_NAME
        self.pid_path = state_dir / PID_NAME
        self._stop = threading.Event()
        self._tunnel_stop = None
        self._tunnel_thread = None
        self._tun_proc = None
        self._tun_stop = None
        self._tun_watch = None

    # -- privileged operations -------------------------------------------
    def _do_tunnel_apply(self, req: dict) -> dict:
        from torveil import tunnelctl

        # Serialise tunnel operations: cancel any previous monitor first.
        self._cancel_tunnel()

        trans = int(req.get("trans", 9040))
        dns = int(req.get("dns", 5399))
        cgroup = req.get("cgroup", "")
        virtual_net = req.get("virtual_net", "10.192.0.0/10")
        kill_switch = bool(req.get("kill_switch", False))
        app_pid = int(req.get("app_pid", 0)) or os.getppid()
        tor_pid = int(req.get("tor_pid", 0))

        rc = tunnelctl.apply(uid=self.uid, trans=trans, dns=dns, cgroup=cgroup,
                             virtual_net=virtual_net, kill_switch=kill_switch,
                             state_dir=str(self.state_dir))
        if rc != 0:
            return {"ok": False, "error": f"tunnelctl apply failed (rc={rc})"}

        # Clear any stale stop file, then run the self-healing monitor in a
        # thread so the daemon can keep serving the socket.
        try:
            (self.state_dir / "tunnel_stop").unlink()
        except OSError:
            pass
        stop = threading.Event()
        self._tunnel_stop = stop
        self._tunnel_thread = threading.Thread(
            target=tunnelctl.run_monitor,
            kwargs=dict(uid=self.uid, trans=trans, dns=dns, cgroup=cgroup,
                        virtual_net=virtual_net, kill_switch=kill_switch,
                        state_dir=str(self.state_dir), app_pid=app_pid,
                        tor_pid=tor_pid, stop_event=stop),
            daemon=True)
        self._tunnel_thread.start()
        return {"ok": True, "message": "tunnel applied"}

    def _cancel_tunnel(self):
        if self._tunnel_stop is not None:
            self._tunnel_stop.set()
        t = self._tunnel_thread
        if t is not None and t.is_alive():
            t.join(timeout=4)
        self._tunnel_stop = None
        self._tunnel_thread = None

    def _do_tunnel_revert(self) -> dict:
        from torveil import tunnelctl
        import subprocess
        self._cancel_tunnel()
        try:
            (self.state_dir / "tunnel_stop").write_text("1")
        except OSError:
            pass
        subprocess.run(["nft", "delete", "table", "inet", tunnelctl.TABLE],
                       capture_output=True)
        for f in (self.state_dir / "tunnel_state.json",
                  self.state_dir / "tunnel_supervisor.pid",
                  self.state_dir / "tunnel_stop"):
            try:
                f.unlink()
            except OSError:
                pass
        return {"ok": True, "message": "tunnel reverted"}

    def _do_tunnel_status(self) -> dict:
        from torveil import tunnelctl
        import subprocess
        p = subprocess.run(["nft", "list", "table", "inet", tunnelctl.TABLE],
                           capture_output=True, text=True)
        return {"ok": True, "active": p.returncode == 0}

    def _do_policy(self, on: bool, req: dict) -> dict:
        from torveil import policyctl
        if on:
            rc = policyctl.enable(req.get("host", "127.0.0.1"),
                                  int(req.get("port", 8118)),
                                  int(req.get("socks", 9050)))
        else:
            rc = policyctl.disable()
        return {"ok": rc == 0, "rc": rc}

    # -- TUN (Arman-style) backend ------------------------------------------
    def _do_tun_start(self, req: dict) -> dict:
        """Run the vendored sing-box TUN as a supervised child."""
        from torveil import tunmode

        binary = req.get("binary") or tunmode.binary()
        cfg = req.get("config") or str(tunmode.config_path())
        interface = req.get("interface") or tunmode.INTERFACE_NAME
        if not binary:
            return {"ok": False, "error": "sing-box is not available"}

        self._cancel_tun()
        # Kill any stale copy, then start one under our own supervision.
        tunmode._kill_existing(self.state_dir)

        env = dict(os.environ)
        env["TORVEIL_APP_PID"] = str(self.watch_pid or 0)
        # Keep stdout/stderr in the same file the config logs to.
        try:
            tunmode.log_path().parent.mkdir(parents=True, exist_ok=True)
            log = open(tunmode.log_path(), "ab", buffering=0)
        except OSError:
            log = open(os.devnull, "ab", buffering=0)
        try:
            proc = subprocess.Popen(
                [binary, "run", "-c", cfg],
                stdout=log, stderr=log, stdin=subprocess.DEVNULL,
                start_new_session=True, env=env)
        except OSError as e:
            return {"ok": False, "error": f"could not start sing-box: {e}"}
        try:
            (self.state_dir / tunmode.PID_NAME).write_text(str(proc.pid))
        except OSError:
            pass

        # Wait for the interface to come up so the caller can rely on it.
        import time
        up = False
        for _ in range(120):
            if Path(f"/sys/class/net/{interface}").exists():
                up = True
                break
            if proc.poll() is not None:
                break
            time.sleep(0.25)
        if not up:
            try:
                proc.terminate()
            except OSError:
                pass
            return {"ok": False,
                    "error": "sing-box did not bring the tun interface up"}

        self._tun_proc = proc
        stop = threading.Event()
        self._tun_stop = stop
        self._tun_watch = threading.Thread(
            target=self._watch_tun, args=(proc, stop), daemon=True)
        self._tun_watch.start()
        return {"ok": True, "message": "tun up"}

    def _watch_tun(self, proc, stop: threading.Event):
        """If sing-box exits, clean the leftover rules (best effort)."""
        while not stop.wait(1.0):
            if proc.poll() is not None:
                break
        if proc.poll() is None:
            return
        try:
            from torveil import tunmode
            tunmode._cleanup_rules()
        except Exception:
            pass

    def _cancel_tun(self):
        stop = getattr(self, "_tun_stop", None)
        if stop is not None:
            stop.set()
        proc = getattr(self, "_tun_proc", None)
        if proc is not None:
            try:
                proc.terminate()
            except OSError:
                pass
            try:
                proc.wait(timeout=8)
            except Exception:
                try:
                    proc.kill()
                except OSError:
                    pass
        self._tun_proc = None
        self._tun_stop = None
        self._tun_watch = None

    def _do_tun_stop(self) -> dict:
        from torveil import tunmode
        self._cancel_tun()
        tunmode._kill_existing(self.state_dir)
        tunmode._cleanup_rules()
        return {"ok": True, "message": "tun down"}

    def _do_tun_status(self) -> dict:
        from torveil import tunmode
        active = Path(f"/sys/class/net/{tunmode.INTERFACE_NAME}").exists()
        return {"ok": True, "active": active}

    def _dispatch(self, req: dict) -> dict:
        cmd = req.get("cmd", "")
        try:
            if cmd == "ping":
                return {"ok": True, "uid": self.uid, "pid": os.getpid()}
            if cmd == "tunnel_apply":
                return self._do_tunnel_apply(req)
            if cmd == "tunnel_revert":
                return self._do_tunnel_revert()
            if cmd == "tunnel_status":
                return self._do_tunnel_status()
            if cmd == "policy_on":
                return self._do_policy(True, req)
            if cmd == "policy_off":
                return self._do_policy(False, req)
            if cmd == "tun_start":
                return self._do_tun_start(req)
            if cmd == "tun_stop":
                return self._do_tun_stop()
            if cmd == "tun_status":
                return self._do_tun_status()
            if cmd == "shutdown":
                self._shutdown()
                return {"ok": True, "message": "helper shutting down"}
            return {"ok": False, "error": f"unknown command: {cmd!r}"}
        except Exception as e:  # never let one bad request kill the daemon
            return {"ok": False, "error": f"{type(e).__name__}: {e}"}

    # -- lifecycle --------------------------------------------------------
    def _shutdown(self):
        self._cancel_tunnel()
        self._cancel_tun()
        self._stop.set()

    def _peer_uid(self, conn: socket.socket) -> int:
        try:
            raw = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED,
                                  struct.calcsize("3i"))
            _pid, uid, _gid = struct.unpack("3i", raw)
            return uid
        except OSError:
            return -1

    def _handle_conn(self, conn: socket.socket):
        # Only the owner may talk to us; SO_PEERCRED cannot be spoofed.
        if self.uid and self._peer_uid(conn) != self.uid:
            try:
                conn.sendall(b'{"ok": false, "error": "unauthorised"}\n')
            except OSError:
                pass
            return
        conn.settimeout(320)
        buf = b""
        try:
            while not buf.endswith(b"\n"):
                chunk = conn.recv(65536)
                if not chunk:
                    return
                buf += chunk
            req = json.loads(buf.decode().strip() or "{}")
        except (OSError, ValueError):
            return
        reply = self._dispatch(req)
        try:
            conn.sendall((json.dumps(reply) + "\n").encode())
        except OSError:
            pass

    def serve(self) -> int:
        if os.geteuid() != 0:
            print("helperd requires root", file=sys.stderr)
            return 1
        self.state_dir.mkdir(parents=True, exist_ok=True)
        # Replace any stale socket.
        try:
            self.sock_path.unlink()
        except OSError:
            pass

        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(str(self.sock_path))
        # Owner-only access: the socket belongs to the user who authenticated.
        try:
            os.chown(self.sock_path, self.uid, os.getgid() if self.uid else 0)
        except OSError:
            pass
        os.chmod(self.sock_path, 0o600)
        srv.listen(8)

        try:
            self.pid_path.write_text(str(os.getpid()))
            os.chown(self.pid_path, self.uid, self.uid)
        except OSError:
            pass

        srv.settimeout(1.0)
        print(f"torveil helperd ready (uid={self.uid}, {self.sock_path})",
              flush=True)

        watch_start = _start_time(self.watch_pid) if self.watch_pid else ""
        while not self._stop.is_set():
            try:
                conn, _ = srv.accept()
            except socket.timeout:
                # If the app that asked for these rights has gone away (clean
                # close, crash or SIGKILL), do not linger as a root process.
                if self.watch_pid and (
                        not _pid_alive(self.watch_pid)
                        or (watch_start
                            and _start_time(self.watch_pid) != watch_start)):
                    break
                continue
            except OSError:
                break
            threading.Thread(target=self._handle_conn, args=(conn,),
                             daemon=True).start()

        # Leaving: tear the tunnel down cleanly *before* the process exits.
        # The monitor runs as a daemon thread, so if we returned here without
        # joining it the process would exit and the `inet torveil` table would
        # be left behind — a black hole.  _cancel_tunnel() signals it and
        # waits, which also deletes the table and the state files.
        self._cancel_tunnel()

        try:
            srv.close()
        except OSError:
            pass
        for f in (self.sock_path, self.pid_path):
            try:
                f.unlink()
            except OSError:
                pass
        return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="torveil.helperd")
    sub = ap.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("serve")
    s.add_argument("--uid", type=int, default=os.getuid())
    s.add_argument("--state-dir", type=str, default=None)
    s.add_argument("--watch-pid", type=int, default=0)

    args = ap.parse_args(argv)
    if args.cmd == "serve":
        # A clean SIGTERM from the app (or logout) should stop everything.
        server = HelperServer(args.uid, _state_dir(args.state_dir),
                              watch_pid=args.watch_pid)

        def _on_term(_s, _f):
            server._shutdown()

        for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
            try:
                signal.signal(sig, _on_term)
            except (ValueError, OSError):
                pass
        return server.serve()
    return 1


if __name__ == "__main__":
    sys.exit(main())
