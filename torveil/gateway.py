"""Gateway mode — share Tor on a port you choose.

This is the third mode: instead of (or in addition to) pointing *this* machine
at Tor, TorVeil opens a SOCKS5 and/or HTTP-CONNECT listener on a port you pick
and optionally exposes it to your local network, so other apps — or other
devices, phones, VMs — can use this machine as a Tor gateway.

Safety
------
* Only the listeners you ask for are opened; nothing is redirected globally.
* When exposed to the LAN, Tor is given an explicit
  ``SocksPolicy accept <cidr>`` for just the scopes you enabled (never
  ``accept *`` unless you specifically choose "anywhere").
* The gateway is torn down on Disconnect and on app exit, and the chosen
  ports are verified free *before* Tor is started so we never half-bind.
* Both ports are configurable, because "run it on my port" usually means the
  user already knows the number they want.

Tor does the listening itself (``SocksPort 0.0.0.0:PORT`` /
``HTTPTunnelPort 0.0.0.0:PORT``); there is no extra proxy process in the
middle, which keeps the attack surface small.
"""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Optional

from . import config

STATE_FILE = config.STATE_DIR / "gateway.json"

# Named exposure scopes -> CIDR that Tor's SocksPolicy will accept.
SCOPES = {
    "local": "127.0.0.1/32",
    "lan": "192.168.0.0/16,10.0.0.0/8,172.16.0.0/12",
    "anywhere": "0.0.0.0/0",
}

# Tor needs an explicit policy per scope; it has no "private ranges" keyword.
SCOPE_CIDRS = {
    "local": ["127.0.0.1/32"],
    "lan": ["192.168.0.0/16", "10.0.0.0/8", "172.16.0.0/12"],
    "anywhere": ["0.0.0.0/0"],
}


@dataclass
class GatewayConfig:
    """What the user asked for in Gateway mode."""

    enabled: bool = False
    socks_port: int = 9050
    http_port: int = 8118
    bind_all: bool = False      # 0.0.0.0 vs 127.0.0.1
    scope: str = "local"        # local | lan | anywhere
    open_socks: bool = True
    open_http: bool = True

    def bind_address(self) -> str:
        return "0.0.0.0" if self.bind_all else "127.0.0.1"

    def socks_policy_lines(self) -> list[str]:
        """Tor's SocksPolicy for the network scopes we allow."""
        cidrs = SCOPE_CIDRS.get(self.scope, SCOPE_CIDRS["local"])
        return [f"SocksPolicy accept {cidr}" for cidr in cidrs]

    def urls(self) -> dict:
        host = self.bind_address()
        out = {}
        if self.open_socks:
            out["socks"] = f"socks5h://{host}:{self.socks_port}"
        if self.open_http:
            out["http"] = f"http://{host}:{self.http_port}"
        return out

    def validate(self) -> Optional[str]:
        """Return an error message, or ``None`` when the settings are sane."""
        if self.scope not in SCOPES:
            return f"unknown scope {self.scope!r}"
        if not (self.open_socks or self.open_http):
            return "enable at least one of the SOCKS or HTTP listeners"
        for port in self._ports():
            if not (1 <= port <= 65535):
                return f"port {port} is out of range"
        if len(set(self._ports())) != len(self._ports()):
            return "the SOCKS and HTTP ports must differ"
        for port in self._ports():
            if port < 1024:
                return (f"port {port} needs administrator rights — pick one "
                        "above 1023")
        # Never collide with Tor's own internal ports.
        reserved = {config.CONTROL_PORT, config.TRANS_PORT}
        for port in self._ports():
            if port in reserved:
                return f"port {port} is reserved for Tor's internal use"
        if self.bind_all and self.scope == "local":
            return ("binding to 0.0.0.0 while only allowing 127.0.0.1 would "
                    "open a port nobody can use — choose LAN or anywhere")
        return None

    def _ports(self) -> list[int]:
        ports = []
        if self.open_socks:
            ports.append(self.socks_port)
        if self.open_http:
            ports.append(self.http_port)
        return ports

    def availability(self, owned=None) -> list[str]:
        """Which requested ports are already taken.

        *owned* is an optional ``callable(port) -> bool`` that reports whether a
        listening port actually belongs to *our own* Tor daemon (e.g. one left
        over from a previous run that was not cleanly disconnected).  Such a
        port is reclaimable, not a conflict, so it is not reported as busy.
        """
        busy = []
        for label, port in (("SOCKS", self.socks_port),
                            ("HTTP", self.http_port)):
            if not self._port_free(port):
                if owned is not None:
                    try:
                        if owned(port):
                            continue
                    except Exception:
                        pass
                busy.append(f"{label} port {port}")
        return busy

    @staticmethod
    def _port_free(port: int) -> bool:
        """True if we could bind TCP *port* on the wildcard address."""
        import socket
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            s.bind(("0.0.0.0", port))
            return True
        except OSError:
            return False
        finally:
            s.close()

    # -- persistence --------------------------------------------------------
    def save(self) -> None:
        try:
            STATE_FILE.parent.mkdir(parents=True, exist_ok=True)
            STATE_FILE.write_text(json.dumps(asdict(self), indent=2))
        except OSError:
            pass

    @classmethod
    def load(cls) -> "GatewayConfig":
        try:
            data = json.loads(Path(STATE_FILE).read_text())
            known = {f for f in cls().__dataclass_fields__}
            return cls(**{k: v for k, v in data.items() if k in known})
        except (OSError, json.JSONDecodeError, TypeError):
            return cls()

    @classmethod
    def clear(cls) -> None:
        try:
            Path(STATE_FILE).unlink()
        except OSError:
            pass


def torrc_lines(cfg: GatewayConfig, want_transparent: bool = False) -> list[str]:
    """Extra torrc lines that implement the gateway.

    The default ``SocksPort 9050`` / ``HTTPTunnelPort 8118`` from the base torrc
    are always kept (the app's own verification and Proxy mode use them); the
    gateway listeners are added on top when they differ.
    """
    if not cfg.enabled:
        return []

    lines: list[str] = []
    bind = cfg.bind_address()

    if cfg.open_socks:
        if not (bind == "127.0.0.1" and cfg.socks_port == config.SOCKS_PORT):
            lines.append(f"SocksPort {bind}:{cfg.socks_port}")
        # SocksPolicy is global: it applies to every SocksPort listener.
        lines += cfg.socks_policy_lines()

    if cfg.open_http:
        if not (bind == "127.0.0.1" and cfg.http_port == config.HTTP_PORT):
            lines.append(f"HTTPTunnelPort {bind}:{cfg.http_port}")

    return lines