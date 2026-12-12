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
import time

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
from gi.repository import Adw, GLib, Gtk  # noqa: E402

from . import brand, config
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

        # Test/demo hook: auto-connect shortly after launch.
        import os
        if os.environ.get("TORVEIL_AUTOCONNECT") == "1":
            GLib.timeout_add(700, self._auto_connect)

    def _auto_connect(self):
        self.ctrl.connect()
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

        self.mode_group.connect("toggled", self._mode_changed)
        self.mode_tunnel.connect("toggled", self._mode_changed)
        row.append(self.mode_group)
        row.append(self.mode_tunnel)
        box.append(row)

        self.mode_hint = Gtk.Label()
        self.mode_hint.add_css_class("tv-subtle")
        box.append(self.mode_hint)
        self._update_mode_hint()
        return box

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
            "• <b>Full tunnel</b> rewrites nftables to redirect all TCP/DNS "
            "through Tor, drops outbound IPv6 instead of leaking it, and runs "
            "a fail-safe watchdog that reverts if Tor stops. It requires "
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

    def _mode_changed(self, btn):
        if not btn.get_active():
            return
        self.ctrl.set_mode(Mode.PROXY if btn is self.mode_group else Mode.TUNNEL)
        self._update_mode_hint()

    def _update_mode_hint(self):
        if self.ctrl.snap.mode == Mode.PROXY:
            self.mode_hint.set_text("System proxy · no root · browsers included")
        else:
            self.mode_hint.set_text("Full tunnel · every packet · needs admin")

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

        self.status_lbl.set_text(
            f"{s.summary}   ({s.progress}%)" if s.state == State.STARTING
            else s.summary)

        self.card_exit.set_value(s.exit_ip or "—",
                                 tone="green" if s.is_tor else None)
        self.card_direct.set_value(s.direct_ip or "—")
        if s.state == State.CONNECTED:
            self.card_tor.set_value("Active" if s.is_tor else "Unconfirmed",
                                    sub=s.detail[:64],
                                    tone="green" if s.is_tor else "amber")
        else:
            self.card_tor.set_value("Inactive", tone="grey")
        self.card_mode.set_value(
            "System proxy" if s.mode == Mode.PROXY else "Full tunnel")

    # -- lifecycle ----------------------------------------------------------
    def _on_close(self, *_):
        # Revert proxy/tunnel and stop Tor so nothing is left running.
        try:
            self.ctrl.proxy.revert()
        except Exception:
            pass
        try:
            if getattr(self.ctrl, "tunnel", None) and self.ctrl.snap.tunnel_active:
                self.ctrl.tunnel.revert()
        except Exception:
            pass
        try:
            self.ctrl.tor.stop()
        except Exception:
            pass
        # Quit the application once this single window closes.
        app = self.get_application()
        if app is not None:
            GLib.idle_add(app.quit)
        return False
