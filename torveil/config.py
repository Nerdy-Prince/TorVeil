"""Filesystem paths, ports and defaults for TorVeil."""

from __future__ import annotations

import os
from pathlib import Path


def _project_root() -> Path:
    """Directory that contains the ``torveil`` package (the repo root)."""
    return Path(__file__).resolve().parent.parent


PROJECT_ROOT = _project_root()

# --- Where things live ------------------------------------------------------
HOME = Path.home()
DATA_DIR = Path(os.environ.get("TORVEIL_DATA_DIR", HOME / ".local/share/torveil"))
CONFIG_DIR = Path(os.environ.get("TORVEIL_CONFIG_DIR", HOME / ".config/torveil"))
STATE_DIR = Path(os.environ.get("TORVEIL_STATE_DIR", HOME / ".local/state/torveil"))
CACHE_DIR = PROJECT_ROOT / ".cache"

TOR_DATA_DIR = DATA_DIR / "tor-data"
LOG_DIR = STATE_DIR / "logs"
RUN_DIR = STATE_DIR / "run"

TORRC_PATH = CONFIG_DIR / "torrc"
LOG_PATH = LOG_DIR / "tor.log"
EVENT_LOG_PATH = LOG_DIR / "events.log"
CONTROL_COOKIE_FILE = TOR_DATA_DIR / "control_auth_cookie"

# Bundled (userspace) Tor expert bundle, extracted under vendor/tor.
VENDOR_TOR_DIR = PROJECT_ROOT / "vendor" / "tor"

# --- Default network ports --------------------------------------------------
SOCKS_PORT = 9050          # SOCKS5 proxy
HTTP_PORT = 8118           # HTTP CONNECT proxy
CONTROL_PORT = 9051        # Tor control port
TRANS_PORT = 9040          # Transparent proxy (used by tunnel mode)

# Tor's DNS resolver (tunnel mode).  5353 is *taken* on virtually every
# desktop by Avahi/mDNS, which binds 0.0.0.0:5353 — a DNSPort on the same
# number silently loses every query.  Use a private port and verify it is
# free at runtime (see config.free_udp_port).
DNS_PORT_PREFERRED = 5399
DNS_PORT = DNS_PORT_PREFERRED

SOCKS_HOST = "127.0.0.1"

# --- Defaults ---------------------------------------------------------------
BOOTSTRAP_TIMEOUT = 180    # seconds to wait for "Bootstrapped 100%"
DEFAULT_EXIT_POLICY = ""   # empty = Tor defaults

# systemd user scope used to isolate Tor's cgroup in tunnel mode.
SCOPE_UNIT = "torveil-tor.scope"

# Virtual address range Tor maps .onion names to (must not overlap the LAN).
VIRTUAL_NET = "10.192.0.0/10"


def ensure_dirs() -> None:
    for d in (DATA_DIR, CONFIG_DIR, STATE_DIR, TOR_DATA_DIR, LOG_DIR, RUN_DIR):
        d.mkdir(parents=True, exist_ok=True)


def _udp_port_free(port: int) -> bool:
    """True if nothing (Avahi, resolved, another Tor) holds UDP *port*.

    We must test the wildcard address: Avahi binds ``0.0.0.0:5353``, which
    still steals loopback traffic bound later to ``127.0.0.1:5353``.
    """
    import socket
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.bind(("0.0.0.0", port))
        return True
    except OSError:
        return False
    finally:
        s.close()


def free_udp_port(preferred: int = DNS_PORT_PREFERRED) -> int:
    """Pick a UDP port that is actually ours to use."""
    for port in (preferred, 5399, 5401, 5403, 15353, 15399):
        if _udp_port_free(port):
            return port
    # Let the kernel choose.
    import socket
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.bind(("0.0.0.0", 0))
        return s.getsockname()[1]
    finally:
        s.close()
