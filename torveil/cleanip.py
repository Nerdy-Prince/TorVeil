"""Clean-IP egress: a standalone Cloudflare WARP exit on its own port.

Why this exists
---------------
Tor's exit IPs are, as a category, pre-flagged by anti-bot systems (Cloudflare
"are you human", Google 429, …).  The Arman VPN the app may sit behind gives a
*Mozilla/Fastly* exit that is clean enough for search engines but still flagged
`proxy: true` and blocked by several WAFs.

Cloudflare **WARP** is a materially cleaner egress for the same traffic: it is a
huge, shared consumer network that Cloudflare does not challenge the same way,
and — crucially — it passes Google.

This module drives the same engine Arman uses (``aether``, a Cloudflare WARP
client) **independently**:

* it can **self-provision its own WARP identity** (``aether --register masque``)
  — no account, no password;
* it runs ``aether`` as a local SOCKS5 (+ HTTP CONNECT) proxy on TorVeil's own
  port, so nothing about the system routing changes and Tor/Arman are untouched;
* it can optionally be pinned to an exit country (``--exit-loc``) and/or dial
  *through an existing proxy* (``--upstream``) so WARP rides inside the VPN the
  system already has.

The result is a second, cleaner exit you can point a specific app (or a browser
profile) at, without touching the transparent tunnel or the live VPN.

Layout
------
    identity   ~/.config/torveil/warp.toml      (self-registered; secret)
    SOCKS5     127.0.0.1:9060
    HTTP       127.0.0.1:9061
    log        <state>/logs/cleanip.log
    pid        <state>/cleanip.pid
"""

from __future__ import annotations

import json
import os
import shutil
import signal
import subprocess
import threading
import time
from pathlib import Path
from typing import Optional

from . import config

# TorVeil's dedicated listen ports for the clean egress (must not collide with
# Tor's 9050/8118 or Arman's 10810/10820).
CLEAN_SOCKS_PORT = 9060
CLEAN_HTTP_PORT = 9061

# aether's optional Tor listener (``--tor``) exposes a Tor SOCKS5 on this port.
CLEAN_TOR_PORT = 9062

IDENTITY_NAME = "warp.toml"


# --- discovery --------------------------------------------------------------

def binary() -> Optional[str]:
    """Locate the ``aether`` Cloudflare-WARP client.

    Order: an explicit override, a copy vendored next to TorVeil, Arman's
    bundled copy, then anything on PATH.
    """
    env = os.environ.get("TORVEIL_AETHER")
    if env and Path(env).is_file() and os.access(env, os.X_OK):
        return env
    candidates = [
        config.PROJECT_ROOT / "vendor" / "aether" / "aether",
        Path.home() / "Public/apps/arman-vpn/core/aether",
        Path("/opt/arman-vpn/core/aether"),
    ]
    for c in candidates:
        if c.is_file() and os.access(c, os.X_OK):
            return str(c)
    return shutil.which("aether")


def available() -> bool:
    return binary() is not None


_SUPPORTED_CACHE: Optional[str] = None


def supported_flags() -> str:
    """The ``aether help`` text (cached), used to gate version-specific flags."""
    global _SUPPORTED_CACHE
    if _SUPPORTED_CACHE is None:
        exe = binary()
        text = ""
        if exe:
            try:
                p = subprocess.run([exe, "help"], capture_output=True,
                                   text=True, timeout=15)
                text = (p.stdout or "") + (p.stderr or "")
            except (OSError, subprocess.SubprocessError):
                text = ""
        _SUPPORTED_CACHE = text
    return _SUPPORTED_CACHE


def supports(flag: str) -> bool:
    """True if the installed aether knows *flag* (older builds lack some)."""
    return flag in supported_flags()


def identity_path() -> Path:
    return config.CONFIG_DIR / IDENTITY_NAME


def log_path() -> Path:
    return config.LOG_DIR / "cleanip.log"


def pid_path() -> Path:
    return config.RUN_DIR / "cleanip.pid"


# --- lifecycle --------------------------------------------------------------

def _normalise_exit_loc(spec: str) -> str:
    """Upper-case an ISO country list like ``us, fr`` -> ``US,FR``.

    WARP's ``--exit-loc`` takes comma-separated ISO codes (optionally with a
    leading ``!``).  Normalising avoids a silent rejection loop from a stray
    space or lower-case code.
    """
    parts = []
    for tok in (spec or "").split(","):
        tok = tok.strip()
        if not tok:
            continue
        neg = tok.startswith("!")
        code = tok.lstrip("!").upper()
        parts.append(("!" if neg else "") + code)
    return ",".join(parts)


class CleanIpManager:
    """Start/stop a standalone WARP exit on TorVeil's own ports."""

    def __init__(self, socks_port: int = CLEAN_SOCKS_PORT,
                 http_port: int = CLEAN_HTTP_PORT):
        self.socks_port = socks_port
        self.http_port = http_port
        self._watch_stop: Optional["threading.Event"] = None
        self._watch_thread = None

    # -- persisted settings --------------------------------------------------
    def _settings_path(self) -> Path:
        return config.STATE_DIR / "cleanip.json"

    def load_settings(self) -> dict:
        default = {
            "enabled": False, "exit_loc": "", "upstream": "",
            "transport": "h2", "fragment": True, "noize": "",
            "handshake_via": "", "nat64": "",
        }
        try:
            data = json.loads(self._settings_path().read_text())
            return {**default, **data}
        except (OSError, ValueError):
            return default

    def save_settings(self, **kw) -> None:
        data = self.load_settings()
        data.update({k: v for k, v in kw.items() if v is not None})
        config.ensure_dirs()
        try:
            tmp = self._settings_path().with_suffix(".json.tmp")
            tmp.write_text(json.dumps(data, indent=2))
            os.replace(tmp, self._settings_path())
        except OSError:
            pass

    def auto_upstream(self) -> str:
        """Auto-detect the VPN proxy to ride inside, if one is listening."""
        import socket
        for port in (10810, 1080, 8080):
            try:
                with socket.create_connection(("127.0.0.1", port), 0.5):
                    return f"socks5://127.0.0.1:{port}"
            except OSError:
                continue
        return ""

    # -- identity -----------------------------------------------------------
    def has_identity(self) -> bool:
        """True if a usable WARP identity file exists (non-empty)."""
        p = identity_path()
        try:
            return p.is_file() and p.stat().st_size > 0
        except OSError:
            return False

    def register(self, timeout: float = 120) -> tuple[bool, str]:
        """Create a fresh WARP identity if we do not have one yet.

        ``aether --register masque`` enrols a *dedicated* WARP device and saves
        it; it needs the internet once.  An existing **non-empty** identity is
        never replaced; a missing or zero-byte one (a failed earlier write) is
        treated as absent and re-created.
        """
        if self.has_identity():
            return True, "WARP identity already present."
        try:
            identity_path().unlink()
        except OSError:
            pass
        exe = binary()
        if not exe:
            return False, "aether (Cloudflare WARP client) is not available."
        config.ensure_dirs()
        try:
            p = subprocess.run(
                [exe, "--register", "masque",
                 "--masque-config", str(identity_path())],
                capture_output=True, text=True, timeout=timeout)
        except (OSError, subprocess.SubprocessError) as e:
            return False, f"registration failed: {e}"
        if self.has_identity():
            return True, "WARP identity registered."
        return False, (p.stderr or p.stdout or "registration produced no identity").strip()[-400:]

    # -- process ------------------------------------------------------------
    def _read_pid(self) -> Optional[int]:
        try:
            return int(pid_path().read_text().strip())
        except (OSError, ValueError):
            return None

    def _pid_alive(self, pid: Optional[int]) -> bool:
        if not pid:
            return False
        try:
            os.kill(pid, 0)
            return True
        except OSError:
            return False

    def status(self) -> dict:
        pid = self._read_pid()
        return {
            "available": available(),
            "identity": self.has_identity(),
            "pid": pid,
            "running": self._pid_alive(pid),
            "socks_port": self.socks_port,
            "http_port": self.http_port,
            "log": str(log_path()),
        }

    def start(self, *, exit_loc: str = "", upstream: str = "",
              transport: str = "h2", fragment: Optional[bool] = None,
              noize: str = "", handshake_via: str = "",
              nat64: str = "", tor: bool = False,
              tor_port: int = CLEAN_TOR_PORT,
              perf: str = "",
              extra: Optional[list[str]] = None,
              wait: float = 75) -> tuple[bool, str]:
        """Launch the WARP exit and wait until SOCKS is answering.

        ``exit_loc``     e.g. ``"DE,FR"`` to require one of those countries
                         (``--exit-loc``); empty = WARP decides.  Accepts a
                         negated form like ``"!IR"`` too.
        ``upstream``     e.g. ``"socks5://127.0.0.1:10810"`` to dial through an
                         existing proxy (Arman), which makes WARP far more
                         robust on a filtered link.
        ``fragment``     split the TLS ClientHello.  Only useful when dialling
                         *directly* to defeat the SNI filter; when riding an
                         upstream (which already escapes the filter) it just
                         costs throughput.  ``None`` (default) auto-selects:
                         off with an upstream, on without one.
        ``handshake_via`` a country/helper to run the initial handshake through
                         (``--handshake-via``) for a foreign exit at full speed.
        ``perf``         resource profile (``--perf`` low/medium/high) — larger
                         buffers/windows for higher throughput.
        """
        exe = binary()
        if not exe:
            return False, ("aether is not available — TorVeil looks for it at "
                           "vendor/aether/aether, in the Arman install, or on PATH.")
        if self._pid_alive(self._read_pid()):
            return True, "Clean-IP egress already running."
        if not self.has_identity():
            ok, msg = self.register()
            if not ok:
                return False, msg

        # Ride inside the VPN automatically when one is listening and the caller
        # did not pin an upstream: WARP direct is flaky on a filtered link.
        if not upstream:
            upstream = self.auto_upstream()
        # Fast default: fragment only helps when dialling *directly* into the
        # SNI filter; with an upstream it is pure overhead (measured ~4x slower).
        if fragment is None:
            fragment = not upstream
        self.save_settings(enabled=True, exit_loc=exit_loc,
                           upstream=upstream, transport=transport,
                           fragment=fragment, noize=noize,
                           handshake_via=handshake_via, nat64=nat64, perf=perf)

        config.ensure_dirs()
        args = [exe, "--masque", "--bind", f"127.0.0.1:{self.socks_port}",
                "--http-proxy", f"127.0.0.1:{self.http_port}",
                "--masque-config", str(identity_path()), "--stats",
                # Reuse the last working gateway on a drop instead of a full
                # rescan: far steadier on a filtered link.
                "--quick-reconnect"]
        if transport == "h2":
            args += ["--h2"]
        elif transport == "h3":
            args += ["--h3"]
        if fragment:
            args += ["--fragment"]
        if perf and supports("--perf"):
            args += ["--perf", perf]
        if noize:
            args += ["--noize", noize]
        if exit_loc:
            args += ["--exit-loc", _normalise_exit_loc(exit_loc)]
        if handshake_via and supports("--handshake-via"):
            args += ["--handshake-via", handshake_via]
        if nat64 and supports("--nat64"):
            args += ["--nat64", nat64]
        if tor:
            # Built-in Tor: aether starts an embedded Tor and leaves a SOCKS5
            # for it on tor_port, with Tor itself carried inside the tunnel.
            args += ["--tor"]
            self._tor_port = tor_port
        if upstream:
            args += ["--upstream", upstream]
        if extra:
            args += list(extra)

        log = open(log_path(), "ab", buffering=0)
        try:
            proc = subprocess.Popen(
                args, stdout=log, stderr=log, stdin=subprocess.DEVNULL,
                start_new_session=True)
        except OSError as e:
            return False, f"could not start aether: {e}"
        try:
            pid_path().write_text(str(proc.pid))
        except OSError:
            pass

        # Wait for the SOCKS port to accept connections.
        import socket
        deadline = time.time() + wait
        while time.time() < deadline:
            if proc.poll() is not None:
                return False, "aether exited during startup (see the log)."
            try:
                with socket.create_connection(("127.0.0.1", self.socks_port), 1.5):
                    return True, "Clean-IP egress up."
            except OSError:
                time.sleep(0.5)
        return False, "aether did not open its SOCKS port in time."

    def stop(self) -> tuple[bool, str]:
        pid = self._read_pid()
        if not self._pid_alive(pid):
            try:
                pid_path().unlink()
            except OSError:
                pass
            self.save_settings(enabled=False)
            return True, "Clean-IP egress was not running."
        try:
            os.kill(pid, signal.SIGTERM)
            for _ in range(50):
                if not self._pid_alive(pid):
                    break
                time.sleep(0.1)
            else:
                os.kill(pid, signal.SIGKILL)
        except OSError:
            pass
        try:
            pid_path().unlink()
        except OSError:
            pass
        self.save_settings(enabled=False)
        return True, "Clean-IP egress stopped."

    # -- self-healing watchdog ----------------------------------------------
    def watch(self, interval: float = 20.0,
              on_event: Optional[callable] = None):
        """Keep the egress alive: restart it if aether dies or stops carrying.

        WARP tunnels drop on a filtered link; without this the user silently
        loses the clean exit.  Started automatically by the GUI; nothing is
        system-wide.  Set TORVEIL_NO_CLEANIP_WATCH=1 to disable.
        """
        if os.environ.get("TORVEIL_NO_CLEANIP_WATCH") == "1":
            return
        if self._watch_thread is not None and self._watch_thread.is_alive():
            return
        self._watch_stop = threading.Event()
        stop = self._watch_stop

        def _loop():
            dead_since = None
            while not stop.wait(interval):
                if not self.load_settings().get("enabled"):
                    dead_since = None
                    continue
                # "Healthy" means the exit actually *carries* traffic, not just
                # that its port is open: aether opens the SOCKS port even before
                # (and without) a working tunnel, so a port check alone would
                # never notice a black-holed exit.  A real request is the only
                # honest test.
                carried = self._http("https://1.1.1.1/cdn-cgi/trace", 15) == "200"
                if carried:
                    dead_since = None
                    continue
                if dead_since is None:
                    dead_since = time.time()
                    continue
                # Give it ~2 intervals to recover on its own, then restart.
                if time.time() - dead_since < interval * 2:
                    continue
                s = self.load_settings()
                self.stop()
                ok, msg = self.start(exit_loc=s.get("exit_loc", ""),
                                     upstream=s.get("upstream", ""),
                                     transport=s.get("transport", "h2"),
                                     fragment=s.get("fragment", None),
                                     noize=s.get("noize", ""),
                                     perf=s.get("perf", ""),
                                     handshake_via=s.get("handshake_via", ""),
                                     nat64=s.get("nat64", ""))
                # A pinned country WARP cannot serve on this vantage (e.g. US
                # here) makes the client loop on "exit location ... rejected".
                # Fall back to auto (let WARP choose) after a failed restart.
                if not ok and s.get("exit_loc"):
                    ok, msg = self.start(exit_loc="",
                                         upstream=s.get("upstream", ""),
                                         transport=s.get("transport", "h2"),
                                         fragment=s.get("fragment", None),
                                         perf=s.get("perf", ""),
                                         noize=s.get("noize", ""))
                    if ok:
                        msg += " (fell back to auto exit)"
                if on_event:
                    try:
                        on_event(f"clean-ip watchdog: {'restarted' if ok else 'restart failed'} ({msg})")
                    except Exception:
                        pass
                dead_since = None

        self._watch_thread = threading.Thread(target=_loop, daemon=True,
                                              name="cleanip-watch")
        self._watch_thread.start()

    def stop_watch(self):
        if self._watch_stop is not None:
            self._watch_stop.set()
        self._watch_thread = None

    # -- login persistence --------------------------------------------------
    def install_user_service(self, upstream: str = "") -> tuple[bool, str]:
        """Install a systemd **user** service that keeps the egress alive.

        The unit re-runs ``cleanip resume`` and ``cleanip watch`` at login, so
        the clean IP is simply there after a reboot — still no root and no
        system-wide routing.  Returns ``(ok, message)``.
        """
        import sys
        unit_dir = Path.home() / ".config" / "systemd" / "user"
        unit_dir.mkdir(parents=True, exist_ok=True)
        proj = str(config.PROJECT_ROOT)
        unit = f"""[Unit]
Description=TorVeil Clean-IP egress (Cloudflare WARP)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
Environment=PYTHONPATH={proj}
ExecStartPre=-{sys.executable} -m torveil.cleanip start{('' if not upstream else ' --upstream ' + upstream)}
ExecStart={sys.executable} -m torveil.cleanip watch --interval 20
Restart=on-failure
RestartSec=10

[Install]
WantedBy=default.target
"""
        path = unit_dir / "torveil-cleanip.service"
        try:
            path.write_text(unit)
        except OSError as e:
            return False, f"could not write {path}: {e}"
        return True, (f"installed {path}; enable with: "
                      "systemctl --user enable --now torveil-cleanip")

    def remove_user_service(self) -> tuple[bool, str]:
        path = Path.home() / ".config" / "systemd" / "user" / "torveil-cleanip.service"
        try:
            path.unlink()
            return True, f"removed {path}"
        except OSError:
            return True, "no user service installed"

    # -- verification -------------------------------------------------------
    def verify(self, timeout: float = 30) -> dict:
        """Confirm the exit IP and whether Google answers (the point of it)."""
        if not self._pid_alive(self._read_pid()):
            return {"ok": False, "detail": "not running"}
        proxy = f"socks5h://127.0.0.1:{self.socks_port}"
        out: dict = {"ok": False, "proxy": proxy}

        def curl(url: str) -> str:
            p = subprocess.run(
                ["curl", "-sS", "--max-time", str(int(timeout)), "-x", proxy, url],
                capture_output=True, text=True)
            return (p.stdout or "").strip()

        trace = curl("https://1.1.1.1/cdn-cgi/trace")
        for line in trace.splitlines():
            if line.startswith(("ip=", "loc=", "colo=", "warp=")):
                k, _, v = line.partition("=")
                out[k] = v
        g = subprocess.run(
            ["curl", "-sS", "-o", "/dev/null", "-w", "%{http_code}",
             "--max-time", str(int(timeout)), "-x", proxy,
             "https://www.google.com/search?q=test"],
            capture_output=True, text=True)
        out["google_http"] = (g.stdout or "").strip()
        out["ok"] = bool(out.get("ip"))
        out["summary"] = (
            f"exit {out.get('ip','?')} ({out.get('loc','?')} via "
            f"{out.get('colo','?')}); Google HTTP {out.get('google_http','?')}")
        return out

    # -- exit quality scoring ----------------------------------------------
    def _http(self, url: str, timeout: float) -> str:
        p = subprocess.run(
            ["curl", "-sS", "-o", "/dev/null", "-w", "%{http_code}",
             "--max-time", str(int(timeout)), "-x",
             f"socks5h://127.0.0.1:{self.socks_port}", url],
            capture_output=True, text=True)
        return (p.stdout or "").strip() or "000"

    def _fraud_score(self, ip: str, timeout: float) -> Optional[int]:
        """Scamalytics fraud score (0 = pristine, 100 = worst) for *ip*.

        This single number is the best proxy for "will sites trust this IP":
        the WARP exit scores ~9, the VPN's Fastly exit ~100, Tor high.  Read via
        the exit itself; returns None if the page is unavailable.
        """
        if not ip:
            return None
        p = subprocess.run(
            ["curl", "-sS", "--max-time", str(int(timeout)), "-A",
             "Mozilla/5.0 (X11; Linux x86_64) Chrome/131.0",
             "-x", f"socks5h://127.0.0.1:{self.socks_port}",
             f"https://scamalytics.com/ip/{ip}"],
            capture_output=True, text=True)
        text = p.stdout or ""
        import re
        m = re.search(r'Fraud Score[^0-9]{0,80}?(\d{1,3})', text) or \
            re.search(r'"score"\s*:\s*"?(\d{1,3})"?', text)
        if not m:
            return None
        try:
            return max(0, min(100, int(m.group(1))))
        except ValueError:
            return None

    def latency(self, timeout: float = 12) -> Optional[float]:
        """Round-trip time (s) to a small Cloudflare endpoint through the exit.

        A clean IP is only useful if it is also fast; this gives a
        comparable number next to the fraud score.
        """
        if not self._pid_alive(self._read_pid()):
            return None
        p = subprocess.run(
            ["curl", "-sS", "-o", "/dev/null", "-w", "%{time_total}",
             "--max-time", str(int(timeout)), "-x",
             f"socks5h://127.0.0.1:{self.socks_port}",
             "https://1.1.1.1/cdn-cgi/trace"],
            capture_output=True, text=True)
        try:
            v = float((p.stdout or "").strip())
            return round(v, 2) if v > 0 else None
        except ValueError:
            return None

    def score(self, timeout: float = 20, settle: float = 30) -> dict:
        """Score this exit on the sites that actually wall people.

        A "clean" exit answers Google (the strictest) and the common WAF-fronted
        sites directly; a blocked one returns 403/429.  Returns a 0-100 score.

        ``settle`` waits until the tunnel actually carries traffic (the exit IP
        resolves) before probing, so a freshly (re)started egress is not scored
        as if it were blocked (all-zeros).
        """
        if not self._pid_alive(self._read_pid()):
            return {"ok": False, "detail": "not running", "score": 0}
        import time as _t
        deadline = _t.time() + settle
        while _t.time() < deadline:
            probe = self._http("https://1.1.1.1/cdn-cgi/trace", min(timeout, 12))
            if probe == "200":
                break
            _t.sleep(2)
        # (name, url, weight, ok_codes) — Google weighs most.
        checks = [
            ("google", "https://www.google.com/search?q=clean-ip", 5,
             ("200", "302")),  # 302 = EU consent redirect, not a wall
            ("google2", "https://www.google.com/gen_204", 2, ("204", "200")),
            ("amazon", "https://www.amazon.com/", 2, ("200", "202")),
            ("bing", "https://www.bing.com/", 2, ("200",)),
            ("reddit", "https://www.reddit.com/", 1, ("200",)),
            ("github", "https://github.com/", 1, ("200",)),
            ("cloudflare", "https://1.1.1.1/cdn-cgi/trace", 1, ("200",)),
            ("openai", "https://openai.com/", 1, ("200",)),
            ("brave", "https://search.brave.com/", 1, ("200",)),
            ("nytimes", "https://www.nytimes.com/", 1, ("200",)),
        ]
        results = {}
        got = 0
        total = 0
        for name, url, w, ok in checks:
            c = self._http(url, timeout)
            results[name] = c
            total += w
            if c in ok:
                got += w
        trace = self._http("https://1.1.1.1/cdn-cgi/trace", timeout)
        ip = loc = colo = ""
        try:
            t = subprocess.run(
                ["curl", "-sS", "--max-time", str(int(timeout)), "-x",
                 f"socks5h://127.0.0.1:{self.socks_port}",
                 "https://1.1.1.1/cdn-cgi/trace"],
                capture_output=True, text=True).stdout
            for line in t.splitlines():
                if line.startswith("ip="):
                    ip = line[3:]
                elif line.startswith("loc="):
                    loc = line[3:]
                elif line.startswith("colo="):
                    colo = line[3:]
        except Exception:
            pass
        fraud = self._fraud_score(ip, timeout)
        rtt = self.latency(timeout)
        return {
            "ok": True, "score": round(100 * got / total) if total else 0,
            "google": results.get("google", "?"), "ip": ip, "loc": loc,
            "colo": colo, "checks": results,
            "fraud_score": fraud, "latency": rtt,
            "summary": (f"score {round(100*got/total) if total else 0}/100  "
                        f"exit {ip} ({loc}/{colo})  google={results.get('google','?')}"
                        + (f"  fraud={fraud}" if fraud is not None else "")
                        + (f"  rtt={rtt}s" if rtt is not None else "")),
        }

    def direct_ip(self, timeout: float = 12) -> str:
        """The real public IP, *without* the clean-IP proxy (for a leak check)."""
        import os as _os
        env = {k: v for k, v in _os.environ.items()
               if k.lower() not in ("http_proxy", "https_proxy", "all_proxy",
                                    "no_proxy")}
        try:
            p = subprocess.run(
                ["curl", "-sS", "--max-time", str(int(timeout)),
                 "https://api.ipify.org"],
                capture_output=True, text=True, env=env)
            return (p.stdout or "").strip()
        except (OSError, subprocess.SubprocessError):
            return ""

    def speedtest(self, mb: int = 25, timeout: float = 90) -> dict:
        """Measure download throughput + round-trip through the exit.

        Uses Cloudflare's speed endpoint (same network as the WARP exit).
        """
        if not self._pid_alive(self._read_pid()):
            return {"ok": False, "detail": "not running"}
        proxy = f"socks5h://127.0.0.1:{self.socks_port}"
        url = f"https://speed.cloudflare.com/__down?bytes={mb*1000*1000}"
        p = subprocess.run(
            ["curl", "-s", "-o", "/dev/null",
             "-w", "%{size_download} %{time_total}", "--max-time", str(int(timeout)),
             "-x", proxy, url], capture_output=True, text=True)
        mbps = None
        try:
            size, tt = [float(x) for x in p.stdout.split()]
            mbps = round(size / tt / 1e6, 2)          # MB/s
        except Exception:
            pass
        rtt = self.latency(timeout=12)
        return {
            "ok": mbps is not None, "mbps": mbps,
            "Mbit_s": round(mbps * 8, 1) if mbps else None,
            "rtt_s": rtt,
            "summary": (f"{mbps:.2f} MB/s ({mbps*8:.1f} Mbit/s), rtt {rtt}s"
                        if mbps else "no throughput"),
        }

    def status_line(self) -> str:
        """A one-line human summary, e.g. for a panel/tray/launcher."""
        st = self.status()
        if not st["available"]:
            return "clean-ip: aether not installed"
        if not st["identity"]:
            return "clean-ip: no WARP identity (run: cleanip register)"
        if not st["running"]:
            return "clean-ip: stopped"
        ip = self.exit_ip_quick()
        if not ip:
            return "clean-ip: running (no exit yet)"
        return f"clean-ip: {ip} via SOCKS 127.0.0.1:{self.socks_port}"

    def exit_ip_quick(self, timeout: float = 10) -> str:
        """The current exit IP through the egress (cheap, for status lines)."""
        if not self._pid_alive(self._read_pid()):
            return ""
        p = subprocess.run(
            ["curl", "-sS", "--max-time", str(int(timeout)), "-x",
             f"socks5h://127.0.0.1:{self.socks_port}", "https://api.ipify.org"],
            capture_output=True, text=True)
        return (p.stdout or "").strip()

    def doctor(self, timeout: float = 15) -> dict:
        """A one-glance health card for the whole clean-IP setup."""
        st = self.status()
        report = {
            "aether": binary(),
            "available": st["available"],
            "identity": st["identity"],
            "running": st["running"],
            "socks": f"127.0.0.1:{self.socks_port}",
            "http": f"127.0.0.1:{self.http_port}",
            "settings": self.load_settings(),
            "exit_ip": "", "exit_loc": "", "colo": "",
            "google_http": "", "fraud_score": None, "latency": None,
            "verdict": "NOT RUNNING",
        }
        if not st["running"]:
            return report
        v = self.verify(timeout=timeout)
        report.update({k: v.get(k, report[k]) for k in
                       ("exit_ip", "google_http")})
        report["exit_ip"] = v.get("ip", "")
        report["exit_loc"] = v.get("loc", "")
        report["colo"] = v.get("colo", "")
        report["fraud_score"] = self._fraud_score(report["exit_ip"], timeout)
        report["latency"] = self.latency(timeout)
        # Leak check: the clean-IP exit must differ from the real (direct) IP.
        direct = self.direct_ip(timeout)
        report["direct_ip"] = direct
        report["no_leak"] = bool(direct) and direct != report["exit_ip"]
        g = report["google_http"]
        report["verdict"] = (
            "CLEAN ✔" if g in ("200", "302") and report["no_leak"] else
            "LEAK — exit equals real IP" if not report["no_leak"] else
            "DEGRADED — Google %s" % g if g else "NO EGRESS")
        return report

    def find_cleanest(self, countries: list[str], tries: int = 2,
                      upstream: str = "", wait: float = 75) -> dict:
        """Rotate the exit across *countries* and keep the best-scoring one.

        WARP picks a gateway/colo per connection, so reconnecting can land a
        cleaner address.  This restarts the egress, scores it, and returns the
        best country to stay on (the egress is left running on it).
        """
        best: dict = {"score": -1}
        best_cc = ""
        for cc in (countries or [""]):
            for _ in range(max(1, tries)):
                self.stop()
                ok, msg = self.start(exit_loc=cc, upstream=upstream, wait=wait)
                if not ok:
                    continue
                s = self.score()
                if s.get("ok") and s.get("score", 0) > best.get("score", -1):
                    best = s
                    best_cc = cc
                # Leave it running on the best-scoring country we've seen so
                # far is handled after the loop; during the loop we just probe.
        # Ensure the best country is the one left running.
        if best_cc or best.get("score", -1) >= 0:
            self.stop()
            self.start(exit_loc=best_cc, upstream=upstream, wait=wait)
            best["country"] = best_cc
        return best


# --- CLI (``python3 -m torveil.cleanip ...``) -------------------------------

def _cli(argv=None) -> int:
    import argparse
    import json
    ap = argparse.ArgumentParser(prog="torveil.cleanip")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("start")
    s.add_argument("--exit-loc", default="")
    s.add_argument("--upstream", default="")
    s.add_argument("--transport", default="h2", choices=["h2", "h3"])
    s.add_argument("--noize", default="")
    s.add_argument("--perf", default="", choices=["", "low", "medium", "high"])
    grp = s.add_mutually_exclusive_group()
    grp.add_argument("--fragment", dest="fragment", action="store_true",
                     default=None, help="split the TLS ClientHello (slow with an upstream)")
    grp.add_argument("--no-fragment", dest="fragment", action="store_false",
                     help="do not fragment (faster; default when riding an upstream)")
    s.add_argument("--handshake-via", default="")
    s.add_argument("--nat64", default="")
    sub.add_parser("stop")
    sub.add_parser("status")
    sub.add_parser("verify")
    sub.add_parser("doctor")
    sub.add_parser("status-line")
    sub.add_parser("speedtest")
    sub.add_parser("register")
    s.add_argument("--tor", action="store_true",
                   help="also expose a Tor SOCKS5 (aether's embedded Tor)")
    s.add_argument("--tor-port", type=int, default=CLEAN_TOR_PORT)
    sub.add_parser("resume",
                   help="restart from saved settings (used at login)")
    inst = sub.add_parser("install-service",
                          help="install a systemd --user service to keep it on")
    inst.add_argument("--upstream", default="")
    sub.add_parser("remove-service")
    w = sub.add_parser("watch", help="run until stopped, self-healing")
    w.add_argument("--interval", type=float, default=20.0)
    sc = sub.add_parser("score")
    sc.add_argument("--countries", default="",
                    help="comma-separated list to rotate across and pick the best")
    sc.add_argument("--tries", type=int, default=2)
    sc.add_argument("--upstream", default="")
    args = ap.parse_args(argv)
    m = CleanIpManager()
    if args.cmd == "start":
        ok, msg = m.start(exit_loc=args.exit_loc, upstream=args.upstream,
                          transport=args.transport, noize=args.noize,
                          fragment=args.fragment, perf=args.perf,
                          handshake_via=args.handshake_via, nat64=args.nat64,
                          tor=args.tor, tor_port=args.tor_port)
        print(msg)
        return 0 if ok else 1
    if args.cmd == "stop":
        ok, msg = m.stop()
        print(msg)
        return 0 if ok else 1
    if args.cmd == "status":
        print(json.dumps(m.status(), indent=2))
        return 0
    if args.cmd == "verify":
        v = m.verify()
        print(json.dumps(v, indent=2))
        return 0 if v.get("ok") else 1
    if args.cmd == "doctor":
        d = m.doctor()
        print(json.dumps(d, indent=2))
        return 0 if d.get("verdict", "").startswith("CLEAN") else 1
    if args.cmd == "status-line":
        print(m.status_line())
        return 0
    if args.cmd == "speedtest":
        print(json.dumps(m.speedtest(), indent=2))
        return 0
    if args.cmd == "register":
        ok, msg = m.register()
        print(msg)
        return 0 if ok else 1
    if args.cmd == "resume":
        s = m.load_settings()
        if not s.get("enabled"):
            print("clean-ip egress is not enabled in saved settings")
            return 0
        ok, msg = m.start(exit_loc=s.get("exit_loc", ""),
                          upstream=s.get("upstream", ""),
                          transport=s.get("transport", "h2"),
                          fragment=s.get("fragment", None),
                          noize=s.get("noize", ""),
                          perf=s.get("perf", ""),
                          handshake_via=s.get("handshake_via", ""),
                          nat64=s.get("nat64", ""))
        print(msg)
        return 0 if ok else 1
    if args.cmd == "install-service":
        ok, msg = m.install_user_service(upstream=args.upstream)
        print(msg)
        return 0 if ok else 1
    if args.cmd == "remove-service":
        ok, msg = m.remove_user_service()
        print(msg)
        return 0 if ok else 1
    if args.cmd == "watch":
        m.watch(interval=args.interval, on_event=lambda s: print(s, flush=True))
        print("watching; Ctrl-C to stop", flush=True)
        try:
            while True:
                time.sleep(3600)
        except KeyboardInterrupt:
            pass
        return 0
    if args.cmd == "score":
        ccs = [c.strip().upper() for c in args.countries.split(",") if c.strip()]
        if ccs:
            best = m.find_cleanest(ccs, tries=args.tries, upstream=args.upstream)
            print(json.dumps(best, indent=2))
            return 0 if best.get("score", -1) >= 0 else 1
        s = m.score()
        print(json.dumps(s, indent=2))
        return 0 if s.get("ok") else 1
    return 1


if __name__ == "__main__":
    import sys
    sys.exit(_cli())
