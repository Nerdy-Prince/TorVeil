"""Application controller: orchestrates Tor + proxy + tunnel off the UI thread.

The GUI talks to this object; it never blocks.  Long operations (bootstrap,
verification, rule application) run in worker threads and push results back
to the GTK main loop through a callback the window provides.
"""

from __future__ import annotations

import subprocess
import threading
import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Callable, Optional

from . import config, verify
from .proxy_manager import ProxyManager
from .tor_manager import TorManager


class State(str, Enum):
    STOPPED = "stopped"
    STARTING = "starting"
    CONNECTED = "connected"
    ERROR = "error"


class Mode(str, Enum):
    PROXY = "proxy"        # system proxy (no root)
    TUNNEL = "tunnel"      # full transparent tunnel (needs root)
    GATEWAY = "gateway"    # share Tor on a port you pick (no root)


@dataclass
class Snapshot:
    state: State = State.STOPPED
    mode: Mode = Mode.PROXY
    progress: int = 0
    summary: str = "Idle"
    exit_ip: str = ""
    direct_ip: str = ""
    is_tor: bool = False
    detail: str = ""
    proxy_active: bool = False
    tunnel_active: bool = False
    gateway_active: bool = False
    gateway_urls: dict = field(default_factory=dict)
    circuits: int = 0
    last_check: float = 0.0
    exit_country: str = ""


class Controller:
    def __init__(self, on_update: Optional[Callable[[Snapshot], None]] = None,
                 on_log: Optional[Callable[[str], None]] = None):
        self.tor = TorManager()
        self.proxy = ProxyManager()
        self.tunnel = None  # lazily imported (may need root)
        self.tunnel_backend = ""  # "tun" | "nft" | ""
        from .gateway import GatewayConfig
        self.gateway = GatewayConfig.load()
        self.snap = Snapshot()
        self._on_update = on_update
        self._on_log = on_log
        self._lock = threading.Lock()
        self._busy = False

        # Load the persisted exit-country choice.
        self.exit_country = ""
        try:
            self.exit_country = (config.CONFIG_DIR / "exit_country").read_text().strip().upper()
        except OSError:
            self.exit_country = ""
        self.tor.exit_country = self.exit_country

        self.tor.add_log_listener(self._tor_log)

    # -- helpers ------------------------------------------------------------
    def _push(self):
        if self._on_update:
            self._on_update(self.snap)

    def _log(self, msg: str):
        if self._on_log:
            self._on_log(msg)

    def _tor_log(self, line: str):
        self.snap.progress = self.tor.progress
        self.snap.summary = self.tor.summary
        if self._on_log and ("Bootstrapped" in line or "[warn]" in line
                             or "[err]" in line):
            self._on_log(line)

    def set_mode(self, mode: Mode):
        self.snap.mode = mode
        self._push()

    def set_country(self, code: str) -> tuple[bool, str]:
        """Choose the exit country ("" = anywhere).  Persisted across runs."""
        from . import geoip
        code = geoip.normalize(code)
        if code and not geoip.find_geoip():
            return False, ("Exit-country selection needs a GeoIP database "
                           "(install tor-geoipdb or keep Tor Browser installed)")
        self.exit_country = code
        self.tor.exit_country = code
        try:
            from . import config
            (config.CONFIG_DIR / "exit_country").write_text(code)
        except OSError:
            pass
        self._push()
        return True, (f"Exit country set to {geoip.country_name(code)}"
                      if code else "Exit country cleared (anywhere)")

    def set_gateway(self, cfg) -> tuple[bool, str]:
        """Store gateway settings; returns (accepted, message)."""
        if self.snap.state in (State.CONNECTED, State.STARTING):
            return False, "disconnect before changing gateway ports"
        err = cfg.validate()
        if err:
            return False, err
        owned = self.tor.owns_port if self.tor.is_running() else None
        busy = cfg.availability(owned=owned)
        if busy:
            return False, "already in use: " + ", ".join(busy)
        self.gateway = cfg
        cfg.save()
        self._push()
        return True, "gateway settings saved"

    # -- public commands (called from UI) -----------------------------------
    def connect(self):
        with self._lock:
            if self._busy:
                return
            self._busy = True
        t = threading.Thread(target=self._connect_worker, daemon=True)
        t.start()

    def disconnect(self):
        with self._lock:
            if self._busy:
                return
            self._busy = True
        threading.Thread(target=self._disconnect_worker, daemon=True).start()

    def rotate(self):
        threading.Thread(target=self._rotate_worker, daemon=True).start()

    def recheck(self):
        threading.Thread(target=self._check_worker, daemon=True).start()

    # -- workers ------------------------------------------------------------
    def _connect_worker(self):
        try:
            # Never run both mechanisms at once: a proxy pointing at
            # 127.0.0.1:8118 while the firewall redirects everything would
            # work by accident, but it hides whether the tunnel is real.
            if self.proxy.is_active():
                self.proxy.revert()
                self.snap.proxy_active = False
                self._log("Cleared the previous system-proxy settings.")

            self.snap.state = State.STARTING
            self.snap.summary = "Starting Tor…"
            self._push()
            self._log("Starting Tor daemon (userspace)…")

            transparent = self.snap.mode == Mode.TUNNEL
            gateway_mode = self.snap.mode == Mode.GATEWAY

            # A leftover Tor from a previous session (app closed without
            # Disconnect) may already hold our gateway ports.  That is *our*
            # daemon, so it must not be reported as "port in use".
            reuse = self.tor.is_running()

            if gateway_mode:
                err = self.gateway.validate()
                if err:
                    self.snap.state = State.ERROR
                    self.snap.summary = f"Gateway: {err}"
                    self._log(self.snap.summary)
                    self._push()
                    return
                owned = (self.tor.owns_port if reuse else None)
                busy = self.gateway.availability(owned=owned)
                if busy:
                    self.snap.state = State.ERROR
                    self.snap.summary = "Gateway ports in use: " + ", ".join(busy)
                    self._log(self.snap.summary)
                    self._push()
                    return

            if reuse:
                # The daemon we launched earlier is still alive.  If its config
                # differs from what we now want (e.g. the user changed the
                # gateway ports, or switched between proxy and gateway), the
                # old listeners are wrong — restart it cleanly instead.
                if not self.tor.running_config_matches(
                        transparent=transparent,
                        gateway=self.gateway if gateway_mode else None,
                        exit_country=self.exit_country):
                    self._log("Restarting Tor to apply the new settings…")
                    self.tor.stop()
                    ok, msg = self.tor.start(
                        transparent=transparent, use_scope=transparent,
                        gateway=self.gateway if gateway_mode else None,
                        exit_country=self.exit_country)
                    self._log(msg)
                    reuse = False
                else:
                    self._log("Adopting the Tor daemon that is already running.")
                    ok, msg = True, "Tor is already running."
            else:
                ok, msg = self.tor.start(transparent=transparent,
                                         use_scope=transparent,
                                         gateway=self.gateway if gateway_mode else None,
                                         exit_country=self.exit_country)
            self._log(msg)
            if not ok:
                self.snap.state = State.ERROR
                self.snap.summary = msg
                self._push()
                return

            # wait for bootstrap.  A cold start — empty DataDirectory, or a
            # slow/flaky uplink (our Tor rides on the other VPN's TUN) — can
            # legitimately take well over a minute while it fetches micro-
            # descriptors.  Aborting early here used to make the UI declare a
            # failure and restart Tor over and over ("قطع و وصل").  Give it a
            # long budget; the progress bar keeps the user informed meanwhile.
            bootstrapped = (self.tor.wait_bootstrapped(timeout=120) if not reuse
                            else (verify.socks_alive(config.SOCKS_HOST, config.SOCKS_PORT)))
            self.snap.progress = self.tor.progress
            if not bootstrapped:
                self.snap.state = State.ERROR
                self.snap.summary = ("Bootstrap failed or timed out."
                                     if not reuse else
                                     "The running Tor is not answering.")
                self._push()
                return
            if not reuse:
                self._log("Tor bootstrapped 100%.")
            self.snap.progress = 100

            if transparent:
                # Full tunnel: apply system-wide capture (needs root).
                # Capture the real IP *before* the tunnel goes up — once the
                # tunnel is active even a "direct" request is redirected, so
                # this is the last moment it can be measured.
                if not self.snap.direct_ip:
                    try:
                        self.snap.direct_ip = verify.direct_ip()
                    except Exception:
                        pass
                if reuse and not self.tor.tor_pid:
                    # Adopted daemon: recover its pid so the cgroup rule can
                    # match its sockets (otherwise the firewall would loop).
                    self.tor.tor_pid = self.tor._read_pid()
                    self.tor.tor_cgroup = self.tor.cgroup_of(self.tor.tor_pid)
                    self.tor.dns_port = (self.tor.adopted_dns_port()
                                         or self.tor.dns_port)

                ok, msg, backend = self._apply_full_tunnel()
                self._log(msg)
                self.snap.tunnel_active = ok
                self.tunnel_backend = backend
                if not ok:
                    self.snap.state = State.ERROR
                    self.snap.summary = msg
                    self._push()
                    self.tor.stop()
                    return
                self._flush_dns_cache()
            elif gateway_mode:
                # Gateway: Tor itself listens on the chosen ports; we only
                # record what to tell the user (and verify below).
                self.snap.gateway_active = True
                self.snap.gateway_urls = self.gateway.urls()
                for label, url in self.snap.gateway_urls.items():
                    self._log(f"Gateway {label.upper()} listening on {url}")
                if self.gateway.scope != "local":
                    self._log("Access is allowed from "
                              f"{self.gateway.scope} hosts only.")
            else:
                self._log("Applying system proxy (no root needed)…")
                ok, msg = self.proxy.apply()
                self._log(msg)
                self.snap.proxy_active = ok
                # The browser policy needs root and may show a password
                # prompt.  Run it alongside verification so Connect never
                # blocks on it.
                threading.Thread(target=self._browser_policy_worker,
                                 daemon=True).start()

            self._verify_and_finish()
        except Exception as e:
            # A crash in a worker thread would otherwise leave the UI stuck at
            # "Connecting…" forever with no explanation.  Surface it instead.
            self.snap.state = State.ERROR
            self.snap.summary = f"Unexpected error: {e}"
            self._log(self.snap.summary)
            self._push()
            try:
                self.tor.stop()
            except Exception:
                pass
        finally:
            with self._lock:
                self._busy = False

    def _apply_full_tunnel(self) -> tuple[bool, str, str]:
        """Bring up Full-tunnel mode; prefer the Arman-style TUN backend.

        The TUN backend (vendored sing-box + gvisor netstack + fake-IP DNS) is
        the strong one: it captures every process by policy routing and
        resolves names at Tor's exit.  The old nftables redirect is kept as a
        fallback for systems without sing-box.

        Returns ``(ok, message, backend)`` where backend is ``"tun"`` or
        ``"nft"``.
        """
        from . import tunmode

        if tunmode.available():
            self._log("Applying Arman-style TUN (userspace netstack)…")
            tun = tunmode.TunMode(socks_port=config.SOCKS_PORT,
                                  dns_port=self.tor.dns_port)
            okc, cmsg = tun.check_config()
            if not okc:
                self._log(f"sing-box config rejected ({cmsg}); falling back "
                          "to the firewall tunnel.")
            else:
                ok, msg = tun.start()
                if ok:
                    self.tunnel = tun  # so disconnect knows what to undo
                    return True, msg, "tun"
                self._log(f"TUN backend failed ({msg}); falling back to the "
                          "firewall tunnel.")

        from .tunnel import TunnelManager
        self.tunnel = TunnelManager(tor_pid=self.tor.tor_pid,
                                    dns_port=self.tor.dns_port)
        ok, msg = self.tunnel.apply()
        if ok:
            # Fail-safe: revert the firewall if Tor ever dies.
            self.tunnel.watch(self.tor, on_lost=self._on_tunnel_lost)
        return ok, msg, "nft"

    def _browser_policy_worker(self):
        """Install the Chrome/Firefox proxy policy in the background."""
        try:
            ok, msg = self.proxy.apply_browser_policy(timeout=120)
            self._log(msg)
        except Exception as e:
            self._log(f"Browser policy skipped: {e}")

    def _verify_and_finish(self):
        tunnel = self.snap.mode == Mode.TUNNEL and self.snap.tunnel_active
        gateway = self.snap.mode == Mode.GATEWAY and self.snap.gateway_active
        self._log("Verifying that traffic exits through Tor…")
        if gateway:
            v = verify.check_port(self.gateway.socks_port
                                  if self.gateway.open_socks
                                  else self.gateway.http_port,
                                  self.gateway.bind_address(),
                                  socks=self.gateway.open_socks)
        elif tunnel:
            v = verify.check_tunnel()
        else:
            v = verify.check(config.SOCKS_PORT, config.HTTP_PORT)
        if not v.ok and tunnel and self.snap.direct_ip:
            # Keep the pre-tunnel real IP visible even though verify leaves it
            # blank in tunnel mode.
            v.direct_ip = self.snap.direct_ip
        self.snap.exit_ip = v.ip
        self.snap.direct_ip = v.direct_ip or self.snap.direct_ip
        self.snap.is_tor = v.is_tor
        self.snap.detail = v.detail

        # When an exit country is pinned, confirm we really landed there.
        # Ask Tor itself (ip-to-country) about the exit IP we observed — the
        # same database Tor uses to honour ExitNodes, so it is authoritative
        # and avoids external geolocation services.
        self.snap.exit_country = ""
        if self.exit_country and self.snap.mode != Mode.GATEWAY and v.ip:
            try:
                got = self.tor.control().circuit_country(v.ip)
            except Exception:
                got = ""
            self.snap.exit_country = got
            if got and got != self.exit_country:
                self._log(f"Note: this circuit exits in {got}, not "
                          f"{self.exit_country} yet — rotate for a fresh one.")
        self.snap.last_check = time.time()
        if v.ok:
            self.snap.state = State.CONNECTED
            if gateway:
                ports = ", ".join(str(p) for p in
                                  ([self.gateway.socks_port]
                                   if self.gateway.open_socks else [])
                                  + ([self.gateway.http_port]
                                     if self.gateway.open_http else []))
                self.snap.summary = f"Gateway shared on port {ports}"
            else:
                self.snap.summary = ("Protected — whole system routed through Tor"
                                     if tunnel else
                                     "Protected — routed through Tor")
            self._log(f"Verified: exit {v.ip} is a Tor node.")
        elif v.via_proxy:
            self.snap.state = State.CONNECTED
            self.snap.summary = "Connected (Tor unconfirmed)"
            self._log(v.detail)
        else:
            self.snap.state = State.ERROR
            self.snap.summary = "Connected but verification failed"
            self._log(v.detail)
        self._push()

    @staticmethod
    def _flush_dns_cache():
        """Drop answers resolved *before* the tunnel existed.

        Without this the first few minutes still use ISP IPs cached by
        systemd-resolved, which makes the tunnel look broken.
        """
        for cmd in (["resolvectl", "flush-caches"],
                    ["systemd-resolve", "--flush-caches"]):
            try:
                p = subprocess.run(cmd, capture_output=True, timeout=10)
                if p.returncode == 0:
                    return
            except (OSError, subprocess.SubprocessError):
                continue

    def _disconnect_worker(self):
        try:
            self._log("Reverting system proxy…")
            # The policy file needs root; never let a password prompt block the
            # rest of the disconnect (a stale policy is re-cleaned on launch).
            self.proxy.revert(browser_policy=False)
            threading.Thread(target=self._revert_policy_worker,
                             daemon=True).start()
            if self.snap.tunnel_active and self.tunnel:
                # Stop the watchdog first, otherwise stopping Tor makes it
                # think the daemon died and it reports a scary (untrue)
                # "Tor exited unexpectedly" during a normal disconnect.
                try:
                    self.tunnel.stop_watch()
                except Exception:
                    pass
                self._log("Reverting tunnel rules…")
                backend = getattr(self, "tunnel_backend", "nft")
                ok, msg = self.tunnel.stop() if backend == "tun" else \
                    self.tunnel.revert()
                self._log(msg)
                self.tunnel = None
                self.tunnel_backend = ""
            self._log("Stopping Tor…")
            self.tor.stop()
            self.snap.state = State.STOPPED
            self.snap.summary = "Idle"
            self.snap.progress = 0
            self.snap.exit_ip = ""
            self.snap.is_tor = False
            self.snap.proxy_active = False
            self.snap.tunnel_active = False
            self.snap.gateway_active = False
            self.snap.gateway_urls = {}
            self._push()
        finally:
            with self._lock:
                self._busy = False

    def _revert_policy_worker(self):
        try:
            ok, msg = self.proxy.revert_browser_policy_async()
            if msg:
                self._log(msg)
        except Exception:
            pass

    def _rotate_worker(self):
        self._log("Requesting a new Tor circuit…")
        ok = self.tor.rotate_circuit()
        self._log("New circuit." if ok else "Circuit rotation failed.")
        if ok:
            time.sleep(3)
            v = (verify.check_tunnel()
                 if self.snap.mode == Mode.TUNNEL and self.snap.tunnel_active
                 else verify.check(config.SOCKS_PORT, config.HTTP_PORT))
            self.snap.exit_ip = v.ip
            self.snap.is_tor = v.is_tor
            self.snap.detail = v.detail
            self.snap.last_check = time.time()
            self._push()

    def _check_worker(self):
        v = (verify.check_tunnel()
             if self.snap.mode == Mode.TUNNEL and self.snap.tunnel_active
             else verify.check(config.SOCKS_PORT, config.HTTP_PORT))
        if not v.ok and tunnel and self.snap.direct_ip:
            # Keep the pre-tunnel real IP visible even though verify leaves it
            # blank in tunnel mode.
            v.direct_ip = self.snap.direct_ip
        self.snap.exit_ip = v.ip
        self.snap.direct_ip = v.direct_ip or self.snap.direct_ip
        self.snap.is_tor = v.is_tor
        self.snap.detail = v.detail

        # When an exit country is pinned, confirm we really landed there.
        # Ask Tor itself (ip-to-country) about the exit IP we observed — the
        # same database Tor uses to honour ExitNodes, so it is authoritative
        # and avoids external geolocation services.
        self.snap.exit_country = ""
        if self.exit_country and self.snap.mode != Mode.GATEWAY and v.ip:
            try:
                got = self.tor.control().circuit_country(v.ip)
            except Exception:
                got = ""
            self.snap.exit_country = got
            if got and got != self.exit_country:
                self._log(f"Note: this circuit exits in {got}, not "
                          f"{self.exit_country} yet — rotate for a fresh one.")
        self.snap.last_check = time.time()
        self._push()

    def _on_tunnel_lost(self):
        self._log("Tor exited unexpectedly — firewall reverted for safety.")
        self.snap.tunnel_active = False
        self.snap.state = State.ERROR
        self.snap.summary = "Tunnel reverted (Tor stopped)"
        self._push()
