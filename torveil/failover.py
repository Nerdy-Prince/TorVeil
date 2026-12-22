"""Multi-layer VPN failover: Arman > Vista > Clean-IP WARP > sing-box auto.

Runs as a lightweight supervisor that:
  - watches Arman (SOCKS 10810) and Vista (SOCKS 11810) and WARP (SOCKS 9060)
  - exposes a unified SOCKS5/HTTP proxy on 127.0.0.1:10910 (or 1080)
  - routes each new client connection to the first healthy upstream
  - auto-restarts dead brain processes via systemd (Restart=always)
"""

from __future__ import annotations

import json
import os
import signal
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Optional

UPSTREAMS = [
    ("arman", 10810),
    ("vista", 11810),
    ("warp", 9060),
]

STATE_FILE = Path.home() / ".local/state/torveil/failover.json"
PID_FILE = Path.home() / ".local/state/torveil/run/failover.pid"


def port_open(port: int, host: str = "127.0.0.1", timeout: float = 1.0) -> bool:
    try:
        with socket.create_connection((host, port), timeout):
            return True
    except OSError:
        return False


def choose_upstream() -> Optional[int]:
    for _, port in UPSTREAMS:
        if port_open(port):
            return port
    return None


class FailoverProxy:
    def __init__(self, listen_port: int = 10808):
        self.listen_port = listen_port
        self._sock: Optional[socket.socket] = None
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None

    def start(self) -> None:
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", self.listen_port))
        self._sock.listen(256)
        self._sock.settimeout(1.0)
        self._thread = threading.Thread(target=self._accept_loop, daemon=True, name="vpn-failover")
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._sock:
            try:
                self._sock.close()
            except OSError:
                pass
        if self._thread:
            self._thread.join(timeout=3)

    def _accept_loop(self) -> None:
        while not self._stop.is_set():
            try:
                client, addr = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle, args=(client,), daemon=True).start()

    def _relay(self, src: socket.socket, dst: socket.socket) -> None:
        try:
            while True:
                data = src.recv(65536)
                if not data:
                    break
                dst.sendall(data)
        except OSError:
            pass
        finally:
            try:
                dst.shutdown(socket.SHUT_WR)
            except OSError:
                pass
            try:
                src.close()
            except OSError:
                pass
            try:
                dst.close()
            except OSError:
                pass

    def _connect_upstream(self) -> Optional[socket.socket]:
        for _, port in UPSTREAMS:
            try:
                s = socket.create_connection(("127.0.0.1", port), timeout=2.0)
                return s
            except OSError:
                continue
        return None

    def _handle(self, client: socket.socket) -> None:
        try:
            client.settimeout(10.0)
            first = client.recv(1, socket.MSG_PEEK)
            if not first:
                client.close()
                return
            # first byte: 0x05 = SOCKS5, else HTTP proxy
            is_socks = first[0] == 0x05
            upstream = self._connect_upstream()
            if upstream is None:
                client.close()
                return
            if is_socks:
                # simple SOCKS5 relay: read greeting and forward verbatim
                greeting = client.recv(2)
                if len(greeting) < 2:
                    client.close(); upstream.close(); return
                nmethods = greeting[1]
                methods = client.recv(nmethods) if nmethods else b""
                # connect upstream SOCKS5
                upstream.sendall(greeting + methods)
                up_resp = upstream.recv(2)
                if len(up_resp) < 2:
                    client.close(); upstream.close(); return
                client.sendall(up_resp)
                # method selection may require forwarding rest
                # Now forward bidirectionally
                t1 = threading.Thread(target=self._relay, args=(client, upstream), daemon=True)
                t2 = threading.Thread(target=self._relay, args=(upstream, client), daemon=True)
                t1.start(); t2.start(); t1.join(); t2.join()
            else:
                # HTTP proxy: support both CONNECT host:port and plain HTTP
                # Read HTTP request headers
                buf = first
                while b"\r\n\r\n" not in buf and len(buf) < 65536:
                    chunk = client.recv(4096)
                    if not chunk:
                        break
                    buf += chunk
                header_end = buf.find(b"\r\n\r\n")
                if header_end < 0:
                    client.close(); upstream.close(); return
                header_bytes = buf[:header_end + 4]
                rest = buf[header_end + 4:]
                lines = header_bytes.decode("latin1", errors="replace").split("\r\n")
                req_line = lines[0].split()
                if len(req_line) < 2:
                    client.close(); upstream.close(); return
                method, target = req_line[0], req_line[1]
                if method.upper() == "CONNECT":
                    host, _, port = target.rpartition(":")
                    if not host or not port.isdigit():
                        host, port = target, "443"
                    # do SOCKS5 handshake to upstream for CONNECT
                    upstream.sendall(b"\x05\x01\x00")
                    r = upstream.recv(2)
                    if len(r) < 2 or r[1] != 0:
                        client.close(); upstream.close(); return
                    if host.replace(".", "").isdigit():
                        addr = b"\x01" + socket.inet_aton(host)
                    else:
                        hb = host.encode()
                        addr = b"\x03" + bytes([len(hb)]) + hb
                    upstream.sendall(b"\x05\x01\x00" + addr + int(port).to_bytes(2, "big"))
                    sr = upstream.recv(10)
                    if len(sr) < 2 or sr[1] != 0:
                        client.sendall(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
                        client.close(); upstream.close(); return
                    client.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    if rest:
                        upstream.sendall(rest)
                    t1 = threading.Thread(target=self._relay, args=(client, upstream), daemon=True)
                    t2 = threading.Thread(target=self._relay, args=(upstream, client), daemon=True)
                    t1.start(); t2.start(); t1.join(); t2.join()
                else:
                    # Plain HTTP forwarding: parse host and forward via SOCKS5
                    from urllib.parse import urlsplit
                    us = urlsplit(target)
                    host = us.hostname or ""
                    port = str(us.port or 80)
                    path = us.path or "/"
                    if us.query:
                        path += "?" + us.query
                    # rewrite request line to relative path
                    new_req = f"{method} {path} HTTP/1.1\r\n" + "\r\n".join(lines[1:]) + "\r\n\r\n"
                    upstream.sendall(b"\x05\x01\x00")
                    r = upstream.recv(2)
                    if len(r) < 2 or r[1] != 0:
                        client.close(); upstream.close(); return
                    if host.replace(".", "").isdigit():
                        addr = b"\x01" + socket.inet_aton(host)
                    else:
                        hb = host.encode()
                        addr = b"\x03" + bytes([len(hb)]) + hb
                    upstream.sendall(b"\x05\x01\x00" + addr + int(port).to_bytes(2, "big"))
                    sr = upstream.recv(10)
                    if len(sr) < 2 or sr[1] != 0:
                        client.sendall(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
                        client.close(); upstream.close(); return
                    upstream.sendall(new_req.encode("latin1") + rest)
                    t1 = threading.Thread(target=self._relay, args=(client, upstream), daemon=True)
                    t2 = threading.Thread(target=self._relay, args=(upstream, client), daemon=True)
                    t1.start(); t2.start(); t1.join(); t2.join()
        except Exception:
            try:
                client.close()
            except OSError:
                pass


def main() -> int:
    proxy = FailoverProxy(listen_port=10808)
    proxy.start()
    print("VPN failover proxy listening on 127.0.0.1:10808 (arman:10810 > vista:11810 > warp:9060)", flush=True)
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        proxy.stop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
