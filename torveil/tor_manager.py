"""Userspace Tor process manager.

Runs a *client-only* Tor daemon entirely from the user's home directory,
no root required, using either the bundled Tor Expert Bundle or a system
``tor`` binary if one happens to be installed.

The manager owns the lifecycle: write torrc -> spawn -> watch log for
bootstrap -> expose status -> stop.  A singleton lock file prevents two
TorVeil instances from fighting over the same SOCKS port.
"""

from __future__ import annotations

import os
import re
import shutil
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Callable, Optional

from . import config
from .brand import APP_NAME
from .tor_control import TorControl


class TorManager:
    def __init__(self):
        self.proc: Optional[subprocess.Popen] = None
        self.pid_file = config.RUN_DIR / "tor.pid"
        # Chosen at start() time; see config.free_udp_port for why 5353 is
        # unusable on a normal desktop (Avahi owns 0.0.0.0:5353).
        self.dns_port = config.DNS_PORT_PREFERRED
        self._lock = threading.Lock()
        self._log_thread: Optional[threading.Thread] = None
        self._log_stop = threading.Event()
        self._log_listeners: list[Callable[[str], None]] = []

        self.progress = 0
        self.summary = "Not started"
        self.bootstrap_tag = ""
        self.running = False
        self.started_at: Optional[float] = None
        self.tor_pid: Optional[int] = None
        self.tor_cgroup: str = ""
        self.used_scope: bool = False
        self.exit_country: str = ""

    # -- binary discovery ---------------------------------------------------
    def tor_binary(self) -> Optional[str]:
        # 1) our bundled layout: vendor/tor/bin/tor
        bundled = config.VENDOR_TOR_DIR / "bin" / "tor"
        if bundled.exists() and os.access(bundled, os.X_OK):
            return str(bundled)
        # 2) a Tor Expert Bundle layout: vendor/tor/tor/tor
        bundled2 = config.VENDOR_TOR_DIR / "tor" / "tor"
        if bundled2.exists() and os.access(bundled2, os.X_OK):
            return str(bundled2)
        # 3) any bundled tor
        for cand in config.VENDOR_TOR_DIR.rglob("tor"):
            if cand.is_file() and os.access(cand, os.X_OK) and cand.name == "tor":
                return str(cand)
        # 4) system tor
        sys_tor = shutil.which("tor")
        if sys_tor:
            return sys_tor
        return None

    def tor_lib_dir(self) -> Optional[str]:
        lib = config.VENDOR_TOR_DIR / "lib"
        if lib.is_dir():
            return str(lib)
        return None

    def pt_dir(self) -> Optional[str]:
        for cand in config.VENDOR_TOR_DIR.rglob("obfs4proxy"):
            return str(cand.parent)
        return None

    # -- torrc --------------------------------------------------------------
    def write_torrc(self, *, socks=config.SOCKS_PORT, http=config.HTTP_PORT,
                    control=config.CONTROL_PORT, trans=config.TRANS_PORT,
                    dns=None, transparent=False,
                    bridges=None, extra_lines=None,
                    gateway=None, exit_country="") -> Path:
        config.ensure_dirs()
        if dns is None:
            dns = config.free_udp_port()
        self.dns_port = dns
        self.exit_country = exit_country or ""
        lines = [
            f"# {APP_NAME} generated torrc — do not edit while running.",
            "# Client-only: we never relay for others.",
            "ClientOnly 1",
            "AvoidDiskWrites 1",
            f"DataDirectory {config.TOR_DATA_DIR}",
            f"Log notice file {config.LOG_PATH}",
            f"SocksPort {socks}",
            f"HTTPTunnelPort {http}",
            f"ControlPort {control}",
            "CookieAuthentication 1",
            # Specify the cookie path explicitly: CookieAuthFileGroupReadable is
            # a no-op (and Tor logs a warning) unless CookieAuthFile is given.
            f"CookieAuthFile {config.CONTROL_COOKIE_FILE}",
            "CookieAuthFileGroupReadable 1",
        ]
        # Optional exit-country pin (needs a GeoIP database; raises if missing).
        # This also always appends the ExcludeExitNodes line for the notorious,
        # anti-bot-flagged exit operators (geoip.BAD_EXIT_RANGES), so the exit
        # IP is as "clean" as Tor can give — even with no country pinned.
        from . import geoip
        lines += geoip.torrc_lines(exit_country)
        if transparent:
            lines += [
                f"TransPort 127.0.0.1:{trans}",
                f"DNSPort 127.0.0.1:{dns}",
                "TransProxyType default",
                f"VirtualAddrNetworkIPv4 {config.VIRTUAL_NET}",
                "AutomapHostsOnResolve 1",
                "AutomapHostsSuffixes .onion,.exit",
            ]
        # --- Reliability under bursts (the "intermittent" fix) ----------------
        # Multi-account LLM routers (librechat-style, 9Router) fan many
        # connections out at once, often to *different* destinations, so Tor
        # builds a fresh circuit per destination.  Under a burst on a slow or
        # flaky uplink (our Tor itself rides on the other VPN's TUN), a circuit
        # build can stall — and the caller sees it as a "random hang / drop".
        #
        # The single most important knob is CircuitBuildTimeout.  Tor's default
        # is adaptive and starts at 60s; making it a *fixed* 60s (as an earlier
        # build did) turns one dead circuit into a full minute of "nothing is
        # happening" for that request.  We instead bound it at 20s: a circuit
        # that cannot be built is abandoned quickly and retried, so the client
        # fails fast and reconnects rather than hanging.  The rest are the
        # safe, well-tested burst knobs: allow many concurrent builds, keep
        # circuits alive a sane while, rotate periodically so one bad exit is
        # not held forever, and keep a healthy guard set.
        lines += [
            "MaxClientCircuitsPending 64",
            "CircuitBuildTimeout 20",
            "LearnCircuitBuildTimeout 0",
            "MaxCircuitDirtiness 600",
            "KeepalivePeriod 30",
            "NewCircuitPeriod 30",
            "NumEntryGuards 8",
            "NumDirectoryGuards 4",
            "ClientUseIPv4 1",
            "ClientPreferIPv6ORPort 0",
            "SocksTimeout 120",
            # SOCKS isolation is left OFF on purpose: the GUI's SOCKS port is
            # shared by every app, and per-auth isolating would build a new
            # circuit per stream (very slow, and the opposite of what a
            # bursty client needs).  One circuit reused is far more reliable.
        ]
        if bridges:
            lines.append("UseBridges 1")
            for b in bridges:
                lines.append(f"Bridge {b}")
            pt = self.pt_dir()
            if pt:
                lines.append(f"ClientTransportPlugin obfs4 exec {pt}/obfs4proxy")
                lines.append(f"ClientTransportPlugin snowflake exec {pt}/snowflake-client")
        if extra_lines:
            lines += list(extra_lines)
        if gateway is not None and getattr(gateway, "enabled", False):
            # Gateway mode: extra listeners on the user's chosen ports.
            from .gateway import torrc_lines
            lines += torrc_lines(gateway, want_transparent=transparent)

        config.TORRC_PATH.write_text("\n".join(lines) + "\n")
        return config.TORRC_PATH

    # -- log tailing --------------------------------------------------------
    def add_log_listener(self, cb: Callable[[str], None]):
        self._log_listeners.append(cb)

    def _emit(self, msg: str):
        for cb in list(self._log_listeners):
            try:
                cb(msg)
            except Exception:
                pass

    def _tail_log(self):
        """Follow the log file across Tor's log rotation.

        Tor *replaces* its log file (new inode) when it opens a log, so a
        plain ``open()`` + seek(END) ends up watching a deleted file and the
        bootstrap percentage never arrives — the UI then sits at
        "Connecting…" forever.  We therefore re-open whenever the inode
        changes and keep our own byte offset.
        """
        path = config.LOG_PATH
        f = None
        ino = None
        offset = 0

        while not self._log_stop.is_set():
            try:
                st = path.stat()
            except OSError:
                time.sleep(0.15)
                continue

            if f is None or st.st_ino != ino:
                if f is not None:
                    try:
                        f.close()
                    except OSError:
                        pass
                try:
                    f = open(path, "r", errors="replace")
                except OSError:
                    f = None
                    time.sleep(0.2)
                    continue
                ino = st.st_ino
                # A brand-new file: start from the top.  Same file: resume
                # where we left off (nothing is skipped or repeated).
                offset = 0 if offset > st.st_size else offset
                f.seek(offset)

            chunk = f.read()
            if chunk:
                offset += len(chunk.encode(errors="replace"))
                for line in chunk.splitlines():
                    if line.strip():
                        self._handle_log_line(line)
                continue

            if (self.proc is not None and self.proc.poll() is not None
                    and not self.running):
                # Process is gone and nothing more will be written.
                time.sleep(0.2)
                chunk = f.read()
                for line in chunk.splitlines():
                    if line.strip():
                        self._handle_log_line(line)
                break

            time.sleep(0.15)

        if f is not None:
            try:
                f.close()
            except OSError:
                pass

    def _handle_log_line(self, line: str):
        # Persist raw line
        try:
            with open(config.EVENT_LOG_PATH, "a") as ef:
                ef.write(line + "\n")
        except OSError:
            pass
        self._emit(line)

        m = re.search(r"Bootstrapped (\d+)%.*?(?:\((\w+)\))?\s*(.*)", line)
        if "Bootstrapped" in line:
            bm = re.search(r"Bootstrapped (\d+)%", line)
            if bm:
                self.progress = int(bm.group(1))
            sm = re.search(r"Bootstrapped \d+% \((.+?)\)", line)
            if sm:
                self.summary = sm.group(1)
            else:
                self.summary = f"{self.progress}%"
            tag = re.search(r"TAG=(\S+)", line)
            if tag:
                self.bootstrap_tag = tag.group(1)

    # -- lifecycle ----------------------------------------------------------
    def _read_pid(self) -> Optional[int]:
        try:
            return int(self.pid_file.read_text().strip())
        except (OSError, ValueError):
            return None

    def _systemd_run(self) -> Optional[str]:
        return shutil.which("systemd-run")

    # A tiny trampoline that runs the real Tor as its child and kills it the
    # moment this app (the grandparent) disappears — on a crash, SIGKILL, or
    # logout.  We use a watcher process instead of ``preexec_fn`` +
    # PR_SET_PDEATHSIG because that flag binds to the *creating thread* (Tor is
    # launched from a worker thread) and, in scope mode, the direct parent is
    # ``systemd-run`` rather than the app — so it never fired.
    _WATCHER = (
        "import os, signal, subprocess, sys, threading, time\n"
        "ppid = int(os.environ.get('TORVEIL_PARENT_PID', '0') or 0)\n"
        "child = subprocess.Popen(sys.argv[1:])\n"
        "def _fwd(signum, frame):\n"
        "    try:\n"
        "        child.terminate()\n"
        "    except Exception:\n"
        "        pass\n"
        "for _s in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):\n"
        "    try:\n"
        "        signal.signal(_s, _fwd)\n"
        "    except Exception:\n"
        "        pass\n"
        "def _watch():\n"
        "    while child.poll() is None:\n"
        "        time.sleep(1)\n"
        "        if ppid and not os.path.exists('/proc/%d' % ppid):\n"
        "            try:\n"
        "                child.terminate()\n"
        "            except Exception:\n"
        "                pass\n"
        "            return\n"
        "threading.Thread(target=_watch, daemon=True).start()\n"
        "sys.exit(child.wait())\n"
    )

    def _die_with_parent(self, cmd: list) -> list:
        """Wrap *cmd* so Tor dies with the app (crash/SIGKILL/logout).

        Without this, killing the app would leave Tor running — and, in
        Gateway mode, leave SOCKS/HTTP ports open on the LAN.
        """
        return [sys.executable, "-c", self._WATCHER, *cmd]

    def _resolve_scope_pid(self) -> Optional[int]:
        """Get the MainPID of our systemd user scope."""
        for _ in range(40):
            try:
                p = subprocess.run(
                    ["systemctl", "--user", "show", "-p", "MainPID", "--value",
                     config.SCOPE_UNIT],
                    capture_output=True, text=True, timeout=5)
                pid = p.stdout.strip()
                if pid and pid != "0":
                    return int(pid)
            except (OSError, ValueError, subprocess.SubprocessError):
                pass
            time.sleep(0.25)
        return None

    def cgroup_of(self, pid: Optional[int]) -> str:
        if not pid:
            return ""
        try:
            for line in Path(f"/proc/{pid}/cgroup").read_text().splitlines():
                if line.startswith("0::"):
                    return line[3:].lstrip("/")
        except OSError:
            pass
        return ""

    def _pid_is_our_tor(self, pid: int) -> bool:
        """True only if *pid* is alive AND is a tor process we launched."""
        try:
            os.kill(pid, 0)
        except OSError:
            return False
        try:
            cmd = Path(f"/proc/{pid}/cmdline").read_bytes().replace(b"\0", b" ")
            exe = os.readlink(f"/proc/{pid}/exe")
        except OSError:
            # Alive but not inspectable (different user) — treat as not ours.
            return False
        blob = (cmd + b" " + exe.encode(errors="ignore")).lower()
        return b"tor" in blob and b"torveil" in blob

    def is_running(self) -> bool:
        if self.proc is not None and self.proc.poll() is None:
            return True
        pid = self._read_pid()
        if pid:
            return self._pid_is_our_tor(pid)
        return False

    def pid_listening_on(self, port: int) -> Optional[int]:
        """Return the pid of a listening TCP socket on *port*, if knowable."""
        try:
            out = subprocess.run(["ss", "-Hltnp"], capture_output=True,
                                 text=True, timeout=6).stdout
        except (OSError, subprocess.SubprocessError):
            return None
        for line in out.splitlines():
            local = line.split()
            if len(local) < 4:
                continue
            if not local[3].endswith(f":{port}"):
                continue
            m = re.search(r"pid=(\d+)", line)
            if m:
                return int(m.group(1))
        return None

    def owns_port(self, port: int) -> bool:
        """True if *port* is currently held by **our own** Tor daemon.

        Used to tell "another app is using this port" apart from "our previous
        Tor is still running because the app was closed without Disconnect".
        The latter is fully reclaimable and must not be reported as a conflict.
        """
        pid = self.pid_listening_on(port)
        if pid is None:
            return False
        return self._pid_is_our_tor(pid)

    def running_config_matches(self, *, transparent=False,
                               gateway=None, exit_country="") -> bool:
        """True if the *running* Tor was started with the config we now want.

        If the user changed the gateway ports/scope or the exit country, a
        leftover daemon would keep serving the old settings, so the caller
        should restart it.
        """
        try:
            text = config.TORRC_PATH.read_text()
        except OSError:
            return False
        if transparent != ("TransPort" in text):
            return False
        from . import geoip
        code = geoip.normalize(exit_country)
        # Match real directives only — "ExitNodes " is a substring of
        # "ExcludeExitNodes ", so a plain `in` test would misfire.
        exit_lines = [ln for ln in text.splitlines()
                      if ln.strip().startswith("ExitNodes ")]
        if code and f"ExitNodes {{{code}}}" not in [ln.strip() for ln in exit_lines]:
            return False
        if not code and exit_lines:
            return False
        # Make sure the notorious-operator exclusion is present too.
        if geoip.exclude_lines() and not any(
                ln.strip().startswith("ExcludeExitNodes ")
                for ln in text.splitlines()):
            return False
        if gateway is not None and getattr(gateway, "enabled", False):
            from .gateway import torrc_lines
            wanted = [ln for ln in torrc_lines(gateway,
                                               want_transparent=transparent)
                      if ln.strip()]
            for line in wanted:
                if line not in text:
                    return False
        return True

    def start(self, *, transparent=False, bridges=None, extra_lines=None,
              use_scope=False, gateway=None, exit_country="") -> tuple[bool, str]:
        with self._lock:
            if self.is_running():
                return False, "Tor is already running."
            binary = self.tor_binary()
            if not binary:
                return False, ("Tor binary not found. Run the installer or place the "
                               "Tor Expert Bundle under vendor/tor.")
            config.ensure_dirs()
            try:
                torrc = self.write_torrc(transparent=transparent, bridges=bridges,
                                         extra_lines=extra_lines,
                                         gateway=gateway,
                                         exit_country=exit_country)
            except RuntimeError as e:
                return False, str(e)
            try:
                config.LOG_PATH.unlink()
            except OSError:
                pass
            self.progress = 0
            self.summary = "Starting…"
            env = dict(os.environ)
            # Our watcher (see _die_with_parent) watches this pid so Tor dies
            # with the app even across the systemd-run layer.
            env["TORVEIL_PARENT_PID"] = str(os.getpid())
            # Off the app's own "Controlling terminal"; the app is a GUI, so
            # this is only hygiene.
            env.pop("TERM", None)
            pt = self.pt_dir()
            if pt:
                env["PATH"] = pt + os.pathsep + env.get("PATH", "")
            libdir = self.tor_lib_dir()
            if libdir:
                env["LD_LIBRARY_PATH"] = libdir + os.pathsep + env.get("LD_LIBRARY_PATH", "")

            try:
                if use_scope and self._systemd_run():
                    # Run Tor inside a dedicated user scope so tunnel mode can
                    # match exactly Tor's sockets by cgroup v2.
                    #
                    # CRITICAL: a scope left over from an earlier run makes
                    # ``systemd-run --unit torveil-tor`` fail, and the child
                    # then silently lands in the *caller's* cgroup.  That would
                    # make Tor's loop-prevention rule match the whole desktop
                    # (no tunnel) or nothing (traffic loop).  Stop the old
                    # scope and verify placement afterwards.
                    subprocess.run(["systemctl", "--user", "stop",
                                    config.SCOPE_UNIT], capture_output=True)
                    subprocess.run(["systemctl", "--user", "reset-failed",
                                    config.SCOPE_UNIT], capture_output=True)
                    self.proc = subprocess.Popen(
                        ["systemd-run", "--user", "--scope", "--collect",
                         "--unit", config.SCOPE_UNIT.split(".")[0],
                         *self._die_with_parent([binary, "-f", str(torrc)])],
                        stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT,
                        env=env, start_new_session=True)
                    pid = self._resolve_scope_pid()
                    self.tor_pid = pid or self.proc.pid
                    self.tor_cgroup = self.cgroup_of(self.tor_pid)
                    if config.SCOPE_UNIT.split(".")[0] not in self.tor_cgroup:
                        # Do not run tunnel mode in an unverified cgroup.
                        self.proc.terminate()
                        self.proc = None
                        self.tor_pid = None
                        self.tor_cgroup = ""
                        return False, ("Could not isolate Tor in its own cgroup "
                                       "(tunnel mode needs this). Try again.")
                else:
                    # Tie Tor's lifetime to ours (see _die_with_parent).
                    cmd = self._die_with_parent([binary, "-f", str(torrc)])
                    self.proc = subprocess.Popen(
                        cmd,
                        stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT,
                        env=env, start_new_session=True)
                    self.tor_pid = self.proc.pid
            except OSError as e:
                return False, f"Failed to launch Tor: {e}"

            self.pid_file.write_text(str(self.tor_pid))
            if not self.tor_cgroup:
                self.tor_cgroup = self.cgroup_of(self.tor_pid)
            self.used_scope = bool(use_scope and self._systemd_run())
            self.running = True
            self.started_at = time.time()

            self._log_stop.clear()
            self._log_thread = threading.Thread(target=self._tail_log, daemon=True)
            self._log_thread.start()
            return True, "Tor starting."

    def wait_bootstrapped(self, timeout=config.BOOTSTRAP_TIMEOUT,
                          cancel: Optional[Callable[[], bool]] = None) -> bool:
        deadline = time.time() + timeout
        while time.time() < deadline:
            if cancel and cancel():
                return False
            if self.progress >= 100:
                return True
            # If the process itself is gone (and not merely detached into a
            # scope) there is nothing left to wait for.
            if (self.proc is not None and self.proc.poll() is not None
                    and not self.tor_cgroup):
                return False
            time.sleep(0.25)
        return self.progress >= 100

    def start_message(self) -> str:
        """Human-readable reason the last start()/bootstrap failed."""
        try:
            tail = config.LOG_PATH.read_text(errors="replace").strip().splitlines()
        except OSError:
            return ""
        for line in reversed(tail):
            if "[err]" in line or "[warn]" in line:
                return line.split("]", 1)[-1].strip()
        return tail[-1].split("]", 1)[-1].strip() if tail else ""

    def stop(self, timeout=15) -> tuple[bool, str]:
        with self._lock:
            self._log_stop.set()
            # If we used a systemd scope, stop it cleanly.
            if getattr(self, "used_scope", False) and self._systemd_run():
                subprocess.run(["systemctl", "--user", "stop",
                                config.SCOPE_UNIT], capture_output=True)
            pid = self._read_pid()
            target = self.proc if (self.proc and self.proc.poll() is None) else None
            if target is None and pid:
                try:
                    os.kill(pid, signal.SIGTERM)
                    for _ in range(timeout * 10):
                        time.sleep(0.1)
                        try:
                            os.kill(pid, 0)
                        except OSError:
                            break
                    else:
                        os.kill(pid, signal.SIGKILL)
                except OSError:
                    pass
            elif target is not None:
                try:
                    target.terminate()
                    target.wait(timeout=timeout)
                except subprocess.TimeoutExpired:
                    target.kill()
            try:
                self.pid_file.unlink()
            except OSError:
                pass
            self.proc = None
            self.running = False
            self.progress = 0
            self.summary = "Stopped"
            self.tor_pid = None
            self.tor_cgroup = ""
            self.used_scope = False
            return True, "Tor stopped."

    # -- control helpers ----------------------------------------------------
    def adopted_dns_port(self) -> Optional[int]:
        """Read the DNSPort back out of torrc (needed for adopted daemons)."""
        try:
            for line in config.TORRC_PATH.read_text().splitlines():
                line = line.strip()
                if line.lower().startswith("dnsport"):
                    spec = line.split(None, 1)[1]
                    return int(spec.rsplit(":", 1)[-1])
        except (OSError, ValueError, IndexError):
            pass
        return None

    def control(self) -> TorControl:
        return TorControl(port=config.CONTROL_PORT,
                          cookie_file=config.CONTROL_COOKIE_FILE)

    def rotate_circuit(self) -> bool:
        try:
            return self.control().signal_newnym()
        except Exception:
            return False
