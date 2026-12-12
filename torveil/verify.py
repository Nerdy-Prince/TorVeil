"""Verify that traffic is actually exiting through Tor — zero dependencies.

We shell out to ``curl`` (always present on Linux) which speaks SOCKS5 and
SOCKS5h natively, so we can prove that:

* the local SOCKS/HTTP ports are alive, and
* a request routed through them really exits the Tor network.

Direct requests use urllib; proxied requests use curl.  Nothing here needs
root or third-party Python packages.
"""

from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
import urllib.request
from dataclasses import dataclass, field
from typing import Optional

TOR_CHECK_API = "https://check.torproject.org/api/ip"
IP_ECHO_PLAIN = "https://api.ipify.org"
# Cloudflare answers on a bare IP too (no DNS needed) and is reachable almost
# everywhere, including networks that blackhole ipify.
IP_ECHO_TRACE = "https://1.1.1.1/cdn-cgi/trace"


@dataclass
class Verdict:
    via_proxy: bool = False
    is_tor: bool = False
    ip: str = ""
    direct_ip: str = ""
    detail: str = ""
    sources: dict = field(default_factory=dict)
    socks_port: int = 0

    @property
    def ok(self) -> bool:
        return self.via_proxy and self.is_tor


def _have(cmd: str) -> bool:
    return shutil.which(cmd) is not None


# Environment variables that would make a "direct" request secretly proxied.
_PROXY_VARS = ("http_proxy", "https_proxy", "all_proxy",
               "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY",
               "no_proxy")


def _clean_env() -> dict:
    """A copy of os.environ with every proxy variable removed.

    Tunnel-mode verification is only meaningful if the request is *not*
    handed to a proxy by the environment — the firewall is supposed to do
    the work.
    """
    return {k: v for k, v in os.environ.items() if k not in _PROXY_VARS}


def socks_alive(host: str, port: int, timeout: float = 3) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def http_alive(host: str, port: int, timeout: float = 3) -> bool:
    return socks_alive(host, port, timeout)


# --- curl helpers -----------------------------------------------------------
def curl_text(url: str, socks: Optional[str] = None,
              http_proxy: Optional[str] = None, timeout: float = 25,
              clean_env: bool = False) -> str:
    if not _have("curl"):
        raise RuntimeError("curl not available")
    args = ["curl", "-sS", "--max-time", str(int(timeout))]
    if socks:
        args += ["--socks5-hostname", socks]
    elif http_proxy:
        args += ["--proxy", http_proxy]
    args += [url]
    p = subprocess.run(args, capture_output=True, text=True,
                       env=_clean_env() if clean_env else None)
    if p.returncode != 0:
        raise RuntimeError((p.stderr or "curl failed").strip())
    return p.stdout.strip()


def curl_json(url: str, socks: Optional[str] = None,
              http_proxy: Optional[str] = None, timeout: float = 25,
              clean_env: bool = False) -> dict:
    return json.loads(curl_text(url, socks, http_proxy, timeout, clean_env))


# --- direct helpers ---------------------------------------------------------
def _parse_trace(text: str) -> str:
    for line in text.splitlines():
        if line.startswith("ip="):
            return line[3:].strip()
    return ""


IP_COUNTRY_API = "http://ip-api.com/json"


def exit_country(port: int = 9050, timeout: float = 25) -> str:
    """Ask a geolocation API (through the given SOCKS port) for the exit
    country code.  Returns "" on failure.  Used to confirm a pinned exit."""
    try:
        data = curl_json(IP_COUNTRY_API, socks=f"127.0.0.1:{port}",
                         timeout=timeout)
        return str(data.get("countryCode", "")).upper()
    except Exception:
        return ""


def direct_ip() -> str:
    for url, parser in ((IP_ECHO_TRACE, _parse_trace),
                        (IP_ECHO_PLAIN, lambda t: t.strip())):
        try:
            return parser(curl_text(url, timeout=12, clean_env=True)) or ""
        except Exception:
            continue
    return ""


# --- main check -------------------------------------------------------------
def check_port(port: int, host: str = "127.0.0.1", socks: bool = True,
               timeout: float = 25) -> Verdict:
    """Verify a *gateway* port (SOCKS or HTTP) really exits through Tor.

    Used by Gateway mode, where the listener may be on a LAN address and on a
    port the user chose — neither of which is knowable in advance.
    """
    v = Verdict()
    v.direct_ip = direct_ip()
    v.socks_port = port

    endpoint = (f"{host}:{port}" if socks else f"http://{host}:{port}")
    try:
        data = curl_json(TOR_CHECK_API,
                         socks=endpoint if socks else None,
                         http_proxy=None if socks else endpoint,
                         timeout=timeout)
        v.via_proxy = True
        v.ip = str(data.get("IP", ""))
        v.is_tor = bool(data.get("IsTor"))
        v.sources["via_gateway"] = data
        v.detail = ("Traffic exits through the Tor network."
                    if v.is_tor else
                    "The gateway carries traffic but the exit is not Tor.")
        return v
    except Exception as e:
        last = str(e)
    try:
        ip = _parse_trace(curl_text(IP_ECHO_TRACE,
                                    socks=endpoint if socks else None,
                                    http_proxy=None if socks else endpoint,
                                    timeout=timeout))
        v.via_proxy = bool(ip)
        v.ip = ip
        v.is_tor = bool(ip) and bool(v.direct_ip) and ip != v.direct_ip
        v.detail = ("Gateway changes your exit IP but the Tor confirmation "
                    "endpoint was unreachable.")
        return v
    except Exception as e:
        last = f"{last}; {e}"
    v.detail = f"Gateway verification failed: {last}"
    return v


def check(socks_port: int = 9050, http_port: int = 8118,
          host: str = "127.0.0.1", timeout: float = 25) -> Verdict:
    """Verify that traffic really exits through Tor.

    Routes are tried independently so a dead HTTP tunnel port cannot mask a
    healthy SOCKS port (or vice versa).
    """
    v = Verdict()
    socks = f"{host}:{socks_port}"
    http = f"http://{host}:{http_port}"

    v.direct_ip = direct_ip()

    routes = []
    if http_alive(host, http_port):
        routes.append(("http", http))
    if socks_alive(host, socks_port):
        routes.append(("socks", socks))

    if not routes:
        v.detail = "No Tor proxy port is listening yet."
        return v

    errors = []
    for kind, endpoint in routes:
        try:
            data = curl_json(TOR_CHECK_API,
                             http_proxy=endpoint if kind == "http" else None,
                             socks=endpoint if kind == "socks" else None,
                             timeout=timeout)
            v.via_proxy = True
            v.ip = str(data.get("IP", ""))
            v.is_tor = bool(data.get("IsTor"))
            v.sources[f"via_{kind}"] = data
            v.detail = ("Traffic exits through the Tor network."
                        if v.is_tor else
                        "Proxy carries traffic but the exit is not flagged as Tor.")
            if v.is_tor:
                return v
        except Exception as e:
            errors.append(f"{kind}: {e}")

    if v.via_proxy:
        return v

    # check.torproject.org unreachable: at least prove the exit IP changed.
    for kind, endpoint in routes:
        try:
            text = curl_text(
                IP_ECHO_TRACE,
                socks=endpoint if kind == "socks" else None,
                http_proxy=endpoint if kind == "http" else None,
                timeout=timeout)
            ip = _parse_trace(text)
            v.via_proxy = bool(ip)
            v.ip = ip
            v.is_tor = bool(ip) and bool(v.direct_ip) and ip != v.direct_ip
            v.detail = ("Proxy works and your exit IP changed, but the Tor "
                        "confirmation endpoint was unreachable.")
            return v
        except Exception as e:
            errors.append(f"{kind}: {e}")

    v.detail = "Could not reach the proxy: " + "; ".join(errors)
    return v


def check_tunnel(timeout: float = 30) -> Verdict:
    """Verify the *transparent tunnel* with no proxy configuration at all.

    Makes a plain ``curl`` call with every proxy environment variable removed
    and no ``--proxy`` argument, so success proves the firewall is doing the
    redirect.
    """
    v = Verdict()
    # NOTE: with the tunnel active, a *direct* request is also redirected, so
    # "your real IP" cannot be measured here — it would just show the Tor exit.
    # We therefore leave direct_ip empty in tunnel mode to avoid lying to the
    # user; the pre-tunnel IP is shown by the caller from before connecting.
    v.direct_ip = ""
    try:
        data = curl_json(TOR_CHECK_API, timeout=timeout, clean_env=True)
        v.via_proxy = True
        v.ip = str(data.get("IP", ""))
        v.is_tor = bool(data.get("IsTor"))
        v.sources["via_tunnel"] = data
        if v.is_tor:
            v.detail = "Every connection exits through Tor (firewall redirect)."
        else:
            v.detail = ("Traffic reaches the network but the exit is not "
                        "flagged as Tor — the tunnel may be bypassed.")
        return v
    except Exception as e:
        last = str(e)
    try:
        ip = _parse_trace(curl_text(IP_ECHO_TRACE, timeout=timeout,
                                    clean_env=True))
        v.via_proxy = bool(ip)
        v.ip = ip
        v.is_tor = bool(ip) and bool(v.direct_ip) and ip != v.direct_ip
        v.detail = ("Tunnel changes your exit IP but the Tor confirmation "
                    "endpoint was unreachable.")
        return v
    except Exception as e:
        last = f"{last}; {e}"
    v.detail = f"Tunnel verification failed: {last}"
    return v
