"""TorVeil main window — the GUI you actually look at.

Uses Adw.ToolbarView (the correct libadwaita container) so we get a real
top bar (header) and a bottom bar (brand footer) without the deprecated
``set_titlebar`` path.

Layout (top → bottom):
  • HeaderBar with app identity + menu
  • Hero: big status orb + primary Connect/Disconnect button + mode switch
  • Metrics row: exit IP, real IP, Tor status, mode
  • Tabs: Activity log · About
  • Footer brand strip (Nerdy Prince · GitHub · Twitter)
"""

from __future__ import annotations

import subprocess
import threading
import time

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
from gi.repository import Adw, GLib, Gtk  # noqa: E402

from . import brand, config, cleanip
from .controller import Controller, Mode, Snapshot, State
from .widgets import MetricCard, StatusOrb


class MainWindow(Adw.ApplicationWindow):
    def __init__(self, app: Adw.Application):
        super().__init__(application=app)
        self.set_title(brand.APP_NAME)
        self.set_default_size(980, 720)
        self.set_size_request(760, 600)

        self.ctrl = Controller(on_update=self._on_update, on_log=self._on_log)

        self._load_css()
        self._build()
        self.connect("close-request", self._on_close)
        self._on_update(self.ctrl.snap)

        # Ask for administrator rights as soon as the window is on screen, so
        # the password dialog appears immediately instead of surfacing later
        # in the middle of connecting.
        GLib.timeout_add(400, self._request_admin_on_launch)

        # Test/demo hook: auto-connect shortly after launch.
        import os
        if os.environ.get("TORVEIL_AUTOCONNECT") == "1":
            GLib.timeout_add(700, self._auto_connect)

        # Bring the clean-IP egress back up if the user left it on, and keep it
        # self-healing for the whole session.
        GLib.timeout_add(900, self._cleanip_resume)

    def _cleanip_resume(self):
        try:
            s = cleanip.CleanIpManager().load_settings()
            if s.get("enabled"):
                self.cleanip_switch.set_active(True)
        except Exception:
            pass
        return False

    def _auto_connect(self):
        self.ctrl.connect()
        return False

    # -- administrator rights ------------------------------------------------
    def _request_admin_on_launch(self):
        """Show the polkit password dialog right after the window appears.

        On success this also starts the long-lived root helper, so Tunnel mode
        never asks again for the rest of the session.
        """
        threading.Thread(target=self._admin_worker, daemon=True).start()
        return False

    def _admin_worker(self):
        from . import polkit

        ok, msg = polkit.ensure_agent()
        if not ok:
            GLib.idle_add(self._log_idle, f"[admin] {msg}")
            GLib.idle_add(self._set_admin_state, False, msg)
            return

        ok, msg = polkit.ensure_helperd()
        if ok:
            GLib.idle_add(self._log_idle,
                          "[admin] Administrator rights granted — the "
                          "password is not asked again this session.")
        else:
            GLib.idle_add(self._log_idle, f"[admin] {msg}")
        GLib.idle_add(self._set_admin_state, ok, msg)

    def _set_admin_state(self, granted: bool, msg: str = ""):
        """Reflect the admin-rights state in the UI (band + button)."""
        if getattr(self, "admin_band", None) is not None:
            self.admin_band.set_revealed(not granted)
        if getattr(self, "_admin_label", None) is not None:
            if granted:
                self._admin_label.set_label("Administrator rights granted")
                self._admin_icon.set_from_icon_name("emblem-ok-symbolic")
                self.admin_btn.remove_css_class("tv-grant")
            else:
                self._admin_label.set_label("Grant administrator rights")
                self._admin_icon.set_from_icon_name("dialog-password-symbolic")
                self.admin_btn.add_css_class("tv-grant")
        return False

    def _admin_button_text(self) -> str:
        """Label of the admin button (used by tests and accessibility)."""
        return self._admin_label.get_label() if getattr(
            self, "_admin_label", None) is not None else ""

    def _grant_admin_clicked(self, _btn=None):
        """Manual retry — in case the launch-time prompt was dismissed."""
        if getattr(self, "admin_btn", None) is not None:
            self.admin_btn.set_sensitive(False)
            self._admin_label.set_label("Waiting for password…")
        threading.Thread(target=self._admin_retry_worker, daemon=True).start()

    def _admin_retry_worker(self):
        from . import polkit
        ok, msg = polkit.ensure_helperd()
        GLib.idle_add(self._log_idle,
                      "[admin] Administrator rights granted." if ok
                      else f"[admin] {msg}")
        GLib.idle_add(self._admin_btn_reenable)
        GLib.idle_add(self._set_admin_state, ok, msg)

    def _admin_btn_reenable(self):
        if getattr(self, "admin_btn", None) is not None:
            self.admin_btn.set_sensitive(True)
        return False

    # -- CSS ----------------------------------------------------------------
    def _load_css(self):
        provider = Gtk.CssProvider()
        css = config.PROJECT_ROOT / "torveil" / "assets" / "style.css"
        provider.load_from_path(str(css))
        Gtk.StyleContext.add_provider_for_display(
            self.get_display(), provider,
            Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION)

    # -- structure ----------------------------------------------------------
    def _build(self):
        self.toolbar_view = Adw.ToolbarView()
        self.toolbar_view.add_top_bar(self._build_header())

        scroller = Gtk.ScrolledWindow()
        scroller.set_policy(Gtk.PolicyType.NEVER, Gtk.PolicyType.AUTOMATIC)
        scroller.set_vexpand(True)
        body = self._build_body()
        body.set_vexpand(True)
        scroller.set_child(body)
        self.toolbar_view.set_content(scroller)

        self.toolbar_view.add_bottom_bar(self._build_footer())
        self.set_content(self.toolbar_view)

    def _build_header(self) -> Adw.HeaderBar:
        header = Adw.HeaderBar()

        title = Adw.WindowTitle(title=brand.APP_NAME, subtitle=brand.APP_TAGLINE)
        header.set_title_widget(title)

        mark = Gtk.Label(label="🛡")
        mark.add_css_class("tv-title")
        mark.set_margin_start(6)
        header.pack_start(mark)

        menu = Gtk.MenuButton()
        menu.set_icon_name("open-menu-symbolic")
        menu.set_tooltip_text("Menu")
        pop = Gtk.Popover()
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=4)
        for m in ("top", "bottom", "start", "end"):
            getattr(box, f"set_margin_{m}")(8)
        for label, cb in [
            ("Rotate circuit (new identity)", self._rotate),
            ("Re-check my IP", self._recheck),
            ("Open log folder", self._open_log_dir),
            ("Relinquish admin rights", self._relinquish_admin),
            ("About TorVeil", self._about),
        ]:
            b = Gtk.Button(label=label)
            b.add_css_class("flat")
            b.set_halign(Gtk.Align.FILL)
            b.connect("clicked", cb)
            box.append(b)
        pop.set_child(box)
        menu.set_popover(pop)
        header.pack_end(menu)
        return header

    # -- body ---------------------------------------------------------------
    def _build_body(self) -> Gtk.Widget:
        root = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=18)
        root.set_margin_top(22)
        root.set_margin_bottom(18)
        root.set_margin_start(26)
        root.set_margin_end(26)
        root.add_css_class("tv-app")

        # Admin-rights banner: only shown while admin rights have not been
        # granted, with a button to grant them manually in case the launch
        # prompt was dismissed.
        self.admin_band = Adw.Banner(
            title="Administrator rights are needed for Full-tunnel mode",
            button_label="Grant",
            revealed=False)
        self.admin_band.connect("button-clicked", self._grant_admin_clicked)
        root.append(self.admin_band)

        # hero orb
        self.orb = StatusOrb()
        root.append(self.orb)

        # primary button
        self.big_btn = Gtk.Button(label="Connect")
        self.big_btn.add_css_class("tv-big")
        self.big_btn.add_css_class("tv-connect")
        self.big_btn.set_halign(Gtk.Align.CENTER)
        self.big_btn.connect("clicked", self._toggle)
        root.append(self.big_btn)

        self.status_lbl = Gtk.Label(label="Idle")
        self.status_lbl.add_css_class("tv-subtle")
        root.append(self.status_lbl)

        # mode switch
        root.append(self._build_mode_switch())

        # Clean-IP egress (standalone Cloudflare WARP on its own port).
        root.append(self._build_cleanip_box())

        # Explicit, always-available admin control.  The launch prompt is
        # automatic, but this guarantees a manual path if it is ever missed.
        self.admin_btn = Gtk.Button()
        self.admin_btn.add_css_class("flat")
        self.admin_btn.add_css_class("tv-grant")
        self.admin_btn.set_halign(Gtk.Align.CENTER)
        self.admin_btn.set_tooltip_text(
            "Ask for the administrator password now (needed for Full tunnel "
            "mode). TorVeil also asks automatically when it starts.")
        self._admin_icon = Gtk.Image.new_from_icon_name("dialog-password-symbolic")
        self._admin_label = Gtk.Label(label="Grant administrator rights")
        _inner = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        _inner.append(self._admin_icon)
        _inner.append(self._admin_label)
        self.admin_btn.set_child(_inner)
        self.admin_btn.connect("clicked", self._grant_admin_clicked)
        root.append(self.admin_btn)

        # metrics
        metrics = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=14)
        metrics.set_homogeneous(True)
        self.card_exit = MetricCard("Exit IP", "—", "🌍", mono=True)
        self.card_direct = MetricCard("Your real IP", "—", "🏠", mono=True)
        self.card_tor = MetricCard("Tor network", "—", "🧅")
        self.card_mode = MetricCard("Mode", "System proxy", "🧩")
        for c in (self.card_exit, self.card_direct, self.card_tor, self.card_mode):
            metrics.append(c)
        root.append(metrics)

        # tabs
        stack = Adw.ViewStack()
        switcher = Adw.ViewSwitcher()
        switcher.set_policy(Adw.ViewSwitcherPolicy.WIDE)
        switcher.set_stack(stack)
        switcher.set_halign(Gtk.Align.CENTER)
        root.append(switcher)

        log_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        self.log_view = Gtk.TextView()
        self.log_view.set_editable(False)
        self.log_view.set_monospace(True)
        self.log_view.set_wrap_mode(Gtk.WrapMode.WORD_CHAR)
        self.log_view.add_css_class("tv-log")
        log_scroll = Gtk.ScrolledWindow()
        log_scroll.set_min_content_height(210)
        log_scroll.add_css_class("tv-log")
        log_scroll.set_child(self.log_view)
        log_box.append(log_scroll)
        stack.add_titled(log_box, "log", "Activity log")
        stack.add_titled(self._build_info(), "info", "About")
        stack.set_vexpand(True)
        root.append(stack)
        return root

    def _build_cleanip_box(self) -> Gtk.Widget:
        """Clean-IP egress: a standalone Cloudflare WARP exit on its own port.

        Google, Cloudflare and many WAFs pre-flag Tor *and* datacenter VPN
        exits, so they show "are you human".  Cloudflare WARP is a materially
        cleaner egress and passes Google.  This runs the WARP client on
        TorVeil's own port (9060), independent of the transparent tunnel and of
        whatever VPN the system already uses, so a specific app — or a browser
        profile — can be pointed at it without routing the whole system.
        """
        card = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        card.add_css_class("tv-card")

        head = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        title = Gtk.Label(label="Clean IP (Cloudflare WARP)")
        title.add_css_class("tv-card-title")
        title.set_xalign(0)
        title.set_hexpand(True)
        head.append(title)
        self.cleanip_switch = Gtk.Switch()
        self.cleanip_switch.set_valign(Gtk.Align.CENTER)
        self.cleanip_switch.set_tooltip_text(
            "Route apps through a Cloudflare WARP exit on its own port — a "
            "much cleaner IP than Tor (Google stops blocking). Nothing is "
            "system-wide: point a browser/app at the port below.")
        head.append(self.cleanip_switch)
        card.append(head)

        self.cleanip_status = Gtk.Label(
            label=f"SOCKS5 127.0.0.1:{cleanip.CLEAN_SOCKS_PORT}  ·  "
                  f"HTTP 127.0.0.1:{cleanip.CLEAN_HTTP_PORT}")
        self.cleanip_status.add_css_class("tv-subtle")
        self.cleanip_status.set_xalign(0)
        self.cleanip_status.set_selectable(True)
        card.append(self.cleanip_status)

        self.cleanip_switch.connect("notify::active", self._cleanip_toggled)
        if not cleanip.available():
            self.cleanip_switch.set_sensitive(False)
            self.cleanip_status.set_text(
                "WARP client (aether) not found on this system.")
        return card

    def _cleanip_toggled(self, sw, _p):
        active = sw.get_active()

        def work():
            mgr = cleanip.CleanIpManager()
            if active:
                ok, msg = mgr.register()
                if not ok and "already" not in msg.lower():
                    GLib.idle_add(self._cleanip_done, False, msg)
                    return
                # Ride inside the VPN if we can see one: WARP direct is flaky on
                # a filtered link, through the VPN it is stable.  Respect a
                # saved exit country too, so the GUI agrees with the CLI.
                saved = mgr.load_settings()
                up = saved.get("upstream", "") or mgr.auto_upstream()
                ok, msg = mgr.start(exit_loc=saved.get("exit_loc", ""),
                                    upstream=up)
                if ok:
                    v = mgr.verify()
                    msg = v.get("summary", msg)
                    mgr.watch(on_event=lambda s: self._log_idle(f"[clean-ip] {s}"))
                else:
                    # A pinned country WARP cannot serve here: retry auto.
                    if saved.get("exit_loc"):
                        ok, msg = mgr.start(exit_loc="", upstream=up)
                        if ok:
                            v = mgr.verify()
                            msg = v.get("summary", msg) + " (auto exit)"
                            mgr.watch(on_event=lambda s: self._log_idle(f"[clean-ip] {s}"))
                    if not ok:
                        mgr.save_settings(enabled=False)
            else:
                ok, msg = mgr.stop()
                mgr.stop_watch()
            GLib.idle_add(self._cleanip_done, ok, msg)

        threading.Thread(target=work, daemon=True).start()

    def _cleanip_done(self, ok: bool, msg: str):
        self._log_idle(f"[clean-ip] {msg}")
        self.cleanip_status.set_text(msg)
        if not ok:
            self.cleanip_switch.set_active(False)
        return False

    def _build_mode_switch(self) -> Gtk.Widget:
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        box.set_halign(Gtk.Align.CENTER)

        lbl = Gtk.Label(label="ROUTING MODE")
        lbl.add_css_class("tv-card-title")
        box.append(lbl)

        row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
        row.set_halign(Gtk.Align.CENTER)

        self.mode_group = Gtk.ToggleButton(label="🧩  System proxy")
        self.mode_group.add_css_class("tv-mode-btn")
        self.mode_group.set_active(True)
        self.mode_group.set_tooltip_text(
            "No root needed — points the desktop, Chrome and Firefox at Tor "
            "through the system proxy settings.")

        self.mode_tunnel = Gtk.ToggleButton(label="🌐  Full tunnel")
        self.mode_tunnel.add_css_class("tv-mode-btn")
        self.mode_tunnel.set_group(self.mode_group)
        self.mode_tunnel.set_tooltip_text(
            "Routes ALL traffic at the firewall level (needs admin rights). "
            "Ready to enable when you choose to test it.")

        self.mode_gateway = Gtk.ToggleButton(label="🔌  Gateway")
        self.mode_gateway.add_css_class("tv-mode-btn")
        self.mode_gateway.set_group(self.mode_group)
        self.mode_gateway.set_tooltip_text(
            "Shares Tor on a port you choose, so other apps — or other "
            "devices on your network — can use this machine as a gateway.")

        self.mode_group.connect("toggled", self._mode_changed)
        self.mode_tunnel.connect("toggled", self._mode_changed)
        self.mode_gateway.connect("toggled", self._mode_changed)
        row.append(self.mode_group)
        row.append(self.mode_tunnel)
        row.append(self.mode_gateway)
        box.append(row)

        # Exit-country selector, always visible.
        box.append(self._build_country_box())

        # Gateway settings, only visible in that mode.
        self.gateway_box = self._build_gateway_box()
        self.gateway_box.set_visible(False)
        box.append(self.gateway_box)

        self.mode_hint = Gtk.Label()
        self.mode_hint.add_css_class("tv-subtle")
        box.append(self.mode_hint)
        self._update_mode_hint()
        return box

    def _build_gateway_box(self) -> Gtk.Widget:
        """Port + exposure controls for Gateway mode."""
        card = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=10)
        card.add_css_class("tv-card")
        card.set_halign(Gtk.Align.FILL)

        title = Gtk.Label(label="SHARE TOR ON A PORT")
        title.add_css_class("tv-card-title")
        title.set_xalign(0)
        card.append(title)

        cfg = self.ctrl.gateway

        # -- listeners -----------------------------------------------------
        listen_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        self.gw_socks_check = Gtk.CheckButton(label="SOCKS5")
        self.gw_socks_check.set_active(cfg.open_socks)
        self.gw_socks_port = Gtk.SpinButton.new_with_range(1024, 65535, 1)
        self.gw_socks_port.set_value(cfg.socks_port)
        self.gw_socks_port.set_width_chars(6)

        self.gw_http_check = Gtk.CheckButton(label="HTTP")
        self.gw_http_check.set_active(cfg.open_http)
        self.gw_http_port = Gtk.SpinButton.new_with_range(1024, 65535, 1)
        self.gw_http_port.set_value(cfg.http_port)
        self.gw_http_port.set_width_chars(6)

        listen_row.append(self.gw_socks_check)
        listen_row.append(self.gw_socks_port)
        listen_row.append(Gtk.Separator(orientation=Gtk.Orientation.VERTICAL))
        listen_row.append(self.gw_http_check)
        listen_row.append(self.gw_http_port)
        card.append(listen_row)

        # -- exposure ------------------------------------------------------
        exp_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        exp_row.append(Gtk.Label(label="Allow from:"))
        self.gw_scope = Gtk.DropDown.new_from_strings(
            ["This machine only", "Local network", "Anywhere (risky)"])
        self.gw_scope.set_selected(
            {"local": 0, "lan": 1, "anywhere": 2}.get(cfg.scope, 0))
        exp_row.append(self.gw_scope)
        card.append(exp_row)

        self.gw_note = Gtk.Label()
        self.gw_note.add_css_class("tv-subtle")
        self.gw_note.set_xalign(0)
        self.gw_note.set_wrap(True)
        card.append(self.gw_note)

        # -- actions -------------------------------------------------------
        btn_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        apply_btn = Gtk.Button(label="Apply")
        apply_btn.add_css_class("flat")
        apply_btn.connect("clicked", self._apply_gateway)
        btn_row.append(apply_btn)
        self.gw_status = Gtk.Label()
        self.gw_status.add_css_class("tv-subtle")
        self.gw_status.set_xalign(0)
        self.gw_status.set_hexpand(True)
        self.gw_status.set_wrap(True)
        btn_row.append(self.gw_status)
        card.append(btn_row)

        for w in (self.gw_socks_check, self.gw_http_check):
            w.connect("toggled", self._gw_inputs_changed)
        for w in (self.gw_socks_port, self.gw_http_port):
            w.connect("value-changed", self._gw_inputs_changed)
        self._update_gateway_note()
        return card

    def _gw_inputs_changed(self, _w=None):
        self._update_gateway_note()

    def _gateway_from_inputs(self):
        from .gateway import GatewayConfig

        scope = ["local", "lan", "anywhere"][self.gw_scope.get_selected()]
        return GatewayConfig(
            enabled=True,
            socks_port=int(self.gw_socks_port.get_value()),
            http_port=int(self.gw_http_port.get_value()),
            bind_all=scope != "local",
            scope=scope,
            open_socks=self.gw_socks_check.get_active(),
            open_http=self.gw_http_check.get_active(),
        )

    def _update_gateway_note(self):
        cfg = self._gateway_from_inputs()
        err = cfg.validate()
        if err:
            self.gw_note.set_text(f"⚠  {err}")
            return
        urls = cfg.urls()
        parts = [f"{k.upper()}: {v}" for k, v in urls.items()]
        note = " · ".join(parts)
        if cfg.scope == "lan":
            note += ("\nOther devices can use your machine's LAN address as "
                     "the proxy host.")
        elif cfg.scope == "anywhere":
            note += ("\n⚠ Anyone who can reach this port can use your "
                     "connection. Only do this on a trusted network.")
        self.gw_note.set_text(note)

    def _apply_gateway(self, _btn=None):
        cfg = self._gateway_from_inputs()
        ok, msg = self.ctrl.set_gateway(cfg)
        self.gw_status.set_text(("✔ " if ok else "✘ ") + msg)
        self._update_gateway_note()

    def _build_country_box(self) -> Gtk.Widget:
        """Pick the Tor exit country ("Anywhere" disables the restriction)."""
        from . import geoip

        card = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        card.add_css_class("tv-card")
        card.set_halign(Gtk.Align.FILL)

        title = Gtk.Label(label="EXIT COUNTRY")
        title.add_css_class("tv-card-title")
        title.set_xalign(0)
        card.append(title)

        row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
        self.country_drop = Gtk.DropDown.new_from_strings(
            [label for _code, label in geoip.COUNTRIES])
        # Preselect the saved country, if any and if it is in our list.
        codes = [c for c, _ in geoip.COUNTRIES]
        cur = self.ctrl.exit_country
        if cur in codes:
            self.country_drop.set_selected(codes.index(cur))
        elif cur:
            # A code outside our shortlist: append it.
            self.country_drop = Gtk.DropDown.new_from_strings(
                [label for _c, label in geoip.COUNTRIES] + [cur])
            self.country_drop.set_selected(len(codes))
        row.append(self.country_drop)

        apply_btn = Gtk.Button(label="Apply")
        apply_btn.add_css_class("flat")
        apply_btn.connect("clicked", self._apply_country)
        row.append(apply_btn)
        card.append(row)

        self.country_note = Gtk.Label()
        self.country_note.add_css_class("tv-subtle")
        self.country_note.set_xalign(0)
        self.country_note.set_wrap(True)
        card.append(self.country_note)
        self._update_country_note()
        return card

    def _selected_country(self) -> str:
        from . import geoip
        codes = [c for c, _ in geoip.COUNTRIES]
        idx = self.country_drop.get_selected() if hasattr(
            self.country_drop, "get_selected") else 0
        if idx < len(codes):
            return codes[idx]
        item = self.country_drop.get_selected_item()
        return geoip.normalize(item.get_string()) if item else ""

    def _update_country_note(self):
        from . import geoip
        code = self._selected_country()
        if self.ctrl.snap.state == State.CONNECTED:
            self.country_note.set_text(
                "Disconnect first to change the exit country.")
            return
        if code and not geoip.find_geoip():
            self.country_note.set_text(
                "⚠ No GeoIP database found — install `tor-geoipdb` or keep a "
                "Tor Browser bundle installed to pin a country.")
            return
        if code:
            extra = ""
            if code in geoip.FLAGGED_COUNTRIES:
                extra = (" ⚠ This country's exits are dominated by one "
                         "heavily-blocked operator; expect more CAPTCHAs.")
            self.country_note.set_text(
                f"Exit relays restricted to {geoip.country_name(code)}. "
                "Notorious, anti-bot-flagged operators are always skipped. "
                "Onion services are unaffected." + extra)
        else:
            self.country_note.set_text(
                "Anywhere — Tor chooses the exit (notorious, anti-bot-"
                "flagged operators are skipped). Pick a country for a "
                "specific exit region.")

    def _apply_country(self, _btn=None):
        if self.ctrl.snap.state in (State.CONNECTED, State.STARTING):
            self.country_note.set_text(
                "Disconnect first to change the exit country.")
            return
        ok, msg = self.ctrl.set_country(self._selected_country())
        self.country_note.set_text(("✔ " if ok else "✘ ") + msg)
        self._update_country_note()

    def _build_info(self) -> Gtk.Widget:
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=14)
        box.set_margin_top(10)
        box.set_margin_bottom(10)

        card = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12)
        card.add_css_class("tv-card")

        hero = Gtk.Label()
        hero.set_xalign(0)
        hero.set_markup(
            f'<span size="xx-large" weight="heavy">{brand.APP_NAME}</span>\n'
            f'<span size="small" alpha="70%">{brand.APP_TAGLINE}</span>')
        card.append(hero)

        desc = Gtk.Label()
        desc.set_wrap(True)
        desc.set_xalign(0)
        desc.set_markup(
            "TorVeil routes your traffic through the <b>Tor anonymity "
            "network</b> — either as a convenient system-wide proxy (no root) "
            "or as a full transparent tunnel for every connection on the "
            "machine. Built for Linux by <b>Nerdy Prince</b>.")
        card.append(desc)

        links = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
        links.append(self._maker_tile("Author", brand.AUTHOR, None, "❤"))
        links.append(self._maker_tile("GitHub", brand.GITHUB_USER,
                                      brand.GITHUB_URL, "🐙"))
        links.append(self._maker_tile("Twitter", "@" + brand.TWITTER_HANDLE,
                                      brand.TWITTER_URL, "🐦"))
        card.append(links)

        ver = Gtk.Label(label=f"Version {brand.APP_VERSION}  ·  {brand.COPYRIGHT}")
        ver.add_css_class("tv-subtle")
        ver.set_xalign(0)
        card.append(ver)
        box.append(card)

        legal = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        legal.add_css_class("tv-card")
        lt = Gtk.Label(label="HOW IT WORKS & SAFETY")
        lt.add_css_class("tv-card-title")
        lt.set_xalign(0)
        legal.append(lt)
        info = Gtk.Label()
        info.set_wrap(True)
        info.set_xalign(0)
        info.set_markup(
            "• <b>System proxy</b> points your desktop at Tor's SOCKS5 (9050) "
            "and HTTP tunnel (8118) ports and additionally installs a managed "
            "policy so <b>Chrome and Firefox</b> really use it — no root, "
            "fully reversible.\n"
            "• <b>Full tunnel</b> opens a real TUN device with a userspace "
            "TCP/IP stack (the same engine Arman VPN uses), captures every "
            "process by policy routing, and resolves names with fake-IP DNS at "
            "Tor's exit — so apps that ignore the proxy still go through Tor. "
            "Outbound IPv6 and UDP are dropped instead of leaked. It requires "
            "administrator rights.\n"
            "• Tor runs in <i>userspace</i> from your home folder — no system "
            "service is installed or modified.")
        legal.append(info)
        box.append(legal)
        return box

    def _maker_tile(self, label, value, url, icon) -> Gtk.Widget:
        tile = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
        tile.add_css_class("tv-card")
        tile.set_hexpand(True)
        ic = Gtk.Label(label=icon)
        tile.append(ic)
        txt = Gtk.Label()
        txt.set_xalign(0)
        txt.set_markup(f'<span size="small" alpha="70%">{label}</span>\n'
                       f'<b>{value}</b>')
        txt.set_hexpand(True)
        tile.append(txt)
        if url:
            btn = Gtk.LinkButton.new_with_label(url, "")
            btn.set_icon_name("go-next-symbolic")
            btn.add_css_class("flat")
            btn.set_tooltip_text(url)
            tile.append(btn)
        return tile

    # -- footer -------------------------------------------------------------
    def _build_footer(self) -> Gtk.Widget:
        footer = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        footer.add_css_class("tv-footer")

        made = Gtk.Label()
        made.set_xalign(0)
        made.set_markup('Made with <span foreground="#e01b24">♥</span> by '
                        f'<b>{brand.AUTHOR}</b>')
        footer.append(made)

        spacer = Gtk.Box()
        spacer.set_hexpand(True)
        footer.append(spacer)

        footer.append(self._brand_link("GitHub", brand.GITHUB_URL,
                                       "web-browser-symbolic"))
        footer.append(self._brand_link("Twitter", brand.TWITTER_URL,
                                       "web-browser-symbolic"))
        return footer

    def _brand_link(self, text, url, icon) -> Gtk.Widget:
        btn = Gtk.LinkButton.new_with_label(url, "")
        inner = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=6)
        inner.append(Gtk.Image.new_from_icon_name(icon))
        inner.append(Gtk.Label(label=text))
        btn.set_child(inner)
        btn.add_css_class("flat")
        btn.set_tooltip_text(url)
        return btn

    # -- handlers -----------------------------------------------------------
    def _toggle(self, _btn):
        if self.ctrl.snap.state in (State.STOPPED, State.ERROR):
            self.ctrl.connect()
        else:
            self.ctrl.disconnect()

    def _rotate(self, _b=None):
        if self.ctrl.snap.state == State.CONNECTED:
            self.ctrl.rotate()

    def _recheck(self, _b=None):
        self.ctrl.recheck()

    def _open_log_dir(self, _b=None):
        subprocess.Popen(["xdg-open", str(config.LOG_DIR)])

    def _relinquish_admin(self, _b=None):
        """Stop the root helper and drop elevated rights until asked again."""
        from . import helperd, polkit
        ok, _ = helperd.call("shutdown", timeout=10)
        self._log_idle("[admin] " + ("Administrator helper stopped." if ok
                                     else "No administrator helper was running."))
        self._set_admin_state(False)
        return False

    def _about(self, _b=None):
        about = Adw.AboutWindow(
            application_name=brand.APP_NAME,
            application_icon="io.github.NerdyPrince.TorVeil",
            version=brand.APP_VERSION,
            developer_name=brand.AUTHOR,
            website=brand.GITHUB_URL,
            issue_url=brand.GITHUB_REPO + "/issues",
            copyright=brand.COPYRIGHT,
            comments=(brand.APP_TAGLINE + "\n\n"
                      f"GitHub: {brand.GITHUB_URL}\n"
                      f"Twitter: {brand.TWITTER_URL}"),
        )
        about.set_transient_for(self)
        about.present()

    def _set_mode_buttons_sensitive(self, sensitive: bool):
        """While connecting/connected, freeze the mode switch.

        Changing mode mid-session would leave the running Tor serving the old
        configuration; the change only takes effect on the next connect, which
        is confusing.  Locking the selector makes that impossible.
        """
        for b in (self.mode_group, self.mode_tunnel, self.mode_gateway):
            b.set_sensitive(sensitive)

    def _mode_changed(self, btn):
        if not btn.get_active():
            return
        if btn is self.mode_group:
            mode = Mode.PROXY
        elif btn is self.mode_tunnel:
            mode = Mode.TUNNEL
        else:
            mode = Mode.GATEWAY
        self.ctrl.set_mode(mode)
        self.gateway_box.set_visible(mode == Mode.GATEWAY)
        self._update_mode_hint()

    def _update_mode_hint(self):
        if self.ctrl.snap.mode == Mode.PROXY:
            self.mode_hint.set_text("System proxy · no root · browsers included")
        elif self.ctrl.snap.mode == Mode.TUNNEL:
            self.mode_hint.set_text("Full tunnel · every packet · needs admin")
        else:
            self.mode_hint.set_text("Gateway · share Tor on a port you pick")

    # -- controller callbacks ----------------------------------------------
    def _on_update(self, snap: Snapshot):
        GLib.idle_add(self._render_idle, snap)

    def _render_idle(self, snap):
        self._render(snap)
        return False

    def _on_log(self, msg: str):
        GLib.idle_add(self._log_idle, f"[{time.strftime('%H:%M:%S')}] {msg}")

    def _log_idle(self, line: str):
        buff = self.log_view.get_buffer()
        buff.insert(buff.get_end_iter(), line + "\n")
        mark = buff.create_mark(None, buff.get_end_iter(), False)
        self.log_view.scroll_mark_onscreen(mark)
        return False

    def _render(self, s: Snapshot):
        if s.state == State.STOPPED:
            self.orb.set_state("idle", "Not connected")
            self.big_btn.set_label("Connect")
            self.big_btn.remove_css_class("tv-danger")
            self.big_btn.add_css_class("tv-connect")
            self.big_btn.set_sensitive(True)
        elif s.state == State.STARTING:
            self.orb.set_state("starting", "Connecting…")
            self.orb.set_progress(s.progress / 100.0)
            self.big_btn.set_label("Connecting…")
            self.big_btn.set_sensitive(False)
        elif s.state == State.CONNECTED:
            self.orb.set_state("on", "Protected")
            self.big_btn.set_label("Disconnect")
            self.big_btn.remove_css_class("tv-connect")
            self.big_btn.add_css_class("tv-danger")
            self.big_btn.set_sensitive(True)
        else:
            self.orb.set_state("error", "Problem")
            self.big_btn.set_label("Retry")
            self.big_btn.set_sensitive(True)

        # Freeze the mode selector while a session is starting/active.
        self._set_mode_buttons_sensitive(s.state == State.STOPPED
                                         or s.state == State.ERROR)

        self.status_lbl.set_text(
            f"{s.summary}   ({s.progress}%)" if s.state == State.STARTING
            else s.summary)

        self.card_exit.set_value(s.exit_ip or "—",
                                 sub=(f"🌍 exit in {s.exit_country}"
                                      if getattr(s, "exit_country", "")
                                      else None),
                                 tone="green" if s.is_tor else None)
        self.card_direct.set_value(s.direct_ip or "—")
        if s.state == State.CONNECTED:
            self.card_tor.set_value("Active" if s.is_tor else "Unconfirmed",
                                    sub=s.detail[:64],
                                    tone="green" if s.is_tor else "amber")
        else:
            self.card_tor.set_value("Inactive", tone="grey")
        self.card_mode.set_value(
            {Mode.PROXY: "System proxy",
             Mode.TUNNEL: "Full tunnel",
             Mode.GATEWAY: "Gateway"}.get(s.mode, "—"))
        if s.mode == Mode.GATEWAY and s.gateway_active and s.gateway_urls:
            self.card_mode.set_value(
                ", ".join(str(u.rsplit(":", 1)[-1])
                          for u in s.gateway_urls.values()) + " (shared)",
                sub="Gateway")

        # Keep the country note in sync with connect state.
        if getattr(self, "country_note", None) is not None:
            self._update_country_note()

    # -- lifecycle ----------------------------------------------------------
    def _on_close(self, *_):
        # Revert proxy and stop Tor immediately (both are instant and need no
        # password).  The *tunnel* firewall is NOT reverted here: doing so would
        # run pkexec on the GUI thread and could pop a password dialog or freeze
        # the window.  Instead we signal the root supervisor to stand down and
        # it removes the table within a second — and it also does so on its own
        # if this process dies for any reason.
        try:
            self.ctrl.proxy.revert(browser_policy=False)
        except Exception:
            pass
        try:
            if getattr(self.ctrl, "snap", None) and self.ctrl.snap.tunnel_active:
                from . import config
                # TUN backend: stop sing-box (needs the helper); nft backend:
                # signal the root supervisor.
                if getattr(self.ctrl, "tunnel_backend", "") == "tun":
                    try:
                        self.ctrl.tunnel.stop()
                    except Exception:
                        pass
                else:
                    try:
                        (config.STATE_DIR / "tunnel_stop").write_text("1")
                    except OSError:
                        pass
        except Exception:
            pass
        try:
            self.ctrl.tor.stop()
        except Exception:
            pass
        # Stop the root helper too: it holds elevated rights for the session
        # and should not outlive the app.  If the tunnel is still up its
        # monitor reverts the firewall first.
        try:
            from . import helperd
            helperd.call("shutdown", timeout=5)
        except Exception:
            pass
        # Quit the application once this single window closes.
        app = self.get_application()
        if app is not None:
            GLib.idle_add(app.quit)
        return False
