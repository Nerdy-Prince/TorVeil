"""Low-level Tor control-port client (no external deps).

Talks to Tor's ControlPort using cookie authentication so we can rotate
circuits (``SIGNAL NEWNYM``), read bootstrap progress, and query circuit
status.  Implemented directly on ``socket`` to avoid a ``stem`` dependency.
"""

from __future__ import annotations

import socket
from pathlib import Path


class TorControlError(RuntimeError):
    pass


class TorControl:
    def __init__(self, host: str = "127.0.0.1", port: int = 9051,
                 cookie_file: Path | None = None, password: str | None = None):
        self.host = host
        self.port = port
        self.cookie_file = Path(cookie_file) if cookie_file else None
        self.password = password

    # -- connection ---------------------------------------------------------
    def _connect(self) -> tuple[socket.socket, object]:
        s = socket.create_connection((self.host, self.port), timeout=10)
        f = s.makefile("rwb", buffering=0)
        return s, f

    @staticmethod
    def _read_reply(f) -> tuple[str, list[str]]:
        lines: list[str] = []
        status = ""
        while True:
            raw = f.readline()
            if not raw:
                raise TorControlError("control connection closed")
            line = raw.decode("utf-8", "replace").rstrip("\r\n")
            if len(line) >= 4 and line[3] == " ":
                status = line[:3]
                lines.append(line[4:])
                break
            if len(line) >= 4 and line[3] == "-":
                lines.append(line[4:])
                continue
            # "+" multiline data block
            if line.startswith("2") and " OK" in line:
                lines.append(line[4:])
                break
            lines.append(line)
            break
        return status, lines

    def _cmd(self, f, command: str) -> tuple[str, list[str]]:
        f.write((command + "\r\n").encode())
        return self._read_reply(f)

    # -- authentication -----------------------------------------------------
    def authenticate(self, f) -> None:
        if self.cookie_file and self.cookie_file.exists():
            cookie = self.cookie_file.read_bytes()
            hexcookie = cookie.hex()
            status, lines = self._cmd(f, f"AUTHENTICATE {hexcookie}")
        elif self.password:
            status, lines = self._cmd(f, f'AUTHENTICATE "{self.password}"')
        else:
            status, lines = self._cmd(f, "AUTHENTICATE")
        if status != "250":
            raise TorControlError(f"auth failed: {status} {lines}")

    # -- public API ---------------------------------------------------------
    def signal_newnym(self) -> bool:
        """Ask Tor for a fresh circuit (new exit IP)."""
        s, f = self._connect()
        try:
            self.authenticate(f)
            status, lines = self._cmd(f, "SIGNAL NEWNYM")
            return status == "250"
        finally:
            f.close()
            s.close()

    def bootstrap_phase(self) -> dict:
        s, f = self._connect()
        try:
            self.authenticate(f)
            status, lines = self._cmd(f, "GETINFO status/bootstrap-phase")
            if status != "250" or not lines:
                return {"progress": 0, "summary": ""}
            info = lines[0]
            d: dict = {}
            for tok in info.replace("=", " ").split():
                pass
            # parse PROGRESS=.. SUMMARY=".."
            import re
            m = re.search(r"PROGRESS=(\d+)", info)
            progress = int(m.group(1)) if m else 0
            sm = re.search(r'SUMMARY="([^"]*)"', info)
            summary = sm.group(1) if sm else info
            tag = re.search(r"TAG=(\S+)", info)
            return {"progress": progress, "summary": summary,
                    "tag": tag.group(1) if tag else ""}
        finally:
            f.close()
            s.close()

    def circuit_status(self) -> list[str]:
        s, f = self._connect()
        try:
            self.authenticate(f)
            status, lines = self._cmd(f, "GETINFO circuit-status")
            return lines if status == "250" else []
        finally:
            f.close()
            s.close()

    def is_reachable(self) -> bool:
        try:
            s, f = self._connect()
            f.close()
            s.close()
            return True
        except OSError:
            return False

    def circuit_country(self, ip: str) -> str:
        """Country code for *ip* using Tor's own GeoIP (GETINFO ip-to-country).

        This is exactly the database Tor itself uses to honour ``ExitNodes``,
        so it is authoritative and needs no network round-trip.
        """
        ip = (ip or "").strip()
        if not ip:
            return ""
        try:
            s, f = self._connect()
        except OSError:
            return ""
        try:
            self.authenticate(f)
            status, lines = self._cmd(f, f"GETINFO ip-to-country/{ip}")
            if status == "250" and lines:
                val = lines[0].split("=", 1)[-1].strip()
                return val.upper() if val and val != "??" else ""
        except (TorControlError, OSError):
            pass
        finally:
            try:
                f.close()
                s.close()
            except OSError:
                pass
        return ""

    def exit_ip(self) -> str:
        """IP of the most recent circuit's exit relay, if known."""
        for line in self.circuit_status():
            if line.startswith("1 BUILT"):
                # ... $FINGERPRINT~name=... ,$FP~exitname,...
                parts = line.split("~")
                if len(parts) >= 2:
                    last = parts[-2]  # the exit is the last hop before PURPOSE
                    fp = last.rsplit("$", 1)[-1].split()[0]
                    return fp
        return ""
