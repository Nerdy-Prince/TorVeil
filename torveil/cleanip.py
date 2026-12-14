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

import os
import shutil
import signal
import subprocess
import time
from pathlib import Path
from typing import Optional

from . import config

# TorVeil's dedicated listen ports for the clean egress (must not collide with
# Tor's 9050/8118 or Arman's 10810/10820).
CLEAN_SOCKS_PORT = 9060
CLEAN_HTTP_PORT = 9061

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


def identity_path() -> Path:
    return config.CONFIG_DIR / IDENTITY_NAME


def log_path() -> Path:
    return config.LOG_DIR / "cleanip.log"


def pid_path() -> Path:
    return config.RUN_DIR / "cleanip.pid"


# --- lifecycle --------------------------------------------------------------

class CleanIpManager:
    """Start/stop a standalone WARP exit on TorVeil's own ports."""

    def __init__(self, socks_port: int = CLEAN_SOCKS_PORT,
                 http_port: int = CLEAN_HTTP_PORT):
        self.socks_port = socks_port
        self.http_port = http_port

    # -- identity -----------------------------------------------------------
    def has_identity(self) -> bool:
        return identity_path().is_file()

    def register(self, timeout: float = 120) -> tuple[bool, str]:
        """Create a fresh WARP identity if we do not have one yet.

        ``aether --register masque`` enrols a *dedicated* WARP device and saves
        it; it needs the internet once.  An existing identity is never replaced.
        """
        if self.has_identity():
            return True, "WARP identity already present."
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
              transport: str = "h2", fragment: bool = True,
              noize: str = "", extra: Optional[list[str]] = None,
              wait: float = 75) -> tuple[bool, str]:
        """Launch the WARP exit and wait until SOCKS is answering.

        ``exit_loc``   e.g. ``"DE,FR"`` to require one of those countries
                       (``--exit-loc``); empty = WARP decides.
        ``upstream``   e.g. ``"socks5://127.0.0.1:10810"`` to dial through an
                       existing proxy (Arman), which makes WARP far more robust
                       on a filtered link.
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
        if noize:
            args += ["--noize", noize]
        if exit_loc:
            args += ["--exit-loc", exit_loc]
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
        return True, "Clean-IP egress stopped."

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
        return {
            "ok": True, "score": round(100 * got / total) if total else 0,
            "google": results.get("google", "?"), "ip": ip, "loc": loc,
            "colo": colo, "checks": results,
            "summary": (f"score {round(100*got/total) if total else 0}/100  "
                        f"exit {ip} ({loc}/{colo})  google={results.get('google','?')}"),
        }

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
    s.add_argument("--no-fragment", action="store_true")
    sub.add_parser("stop")
    sub.add_parser("status")
    sub.add_parser("verify")
    sub.add_parser("register")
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
                          fragment=not args.no_fragment)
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
    if args.cmd == "register":
        ok, msg = m.register()
        print(msg)
        return 0 if ok else 1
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
