"""Reusable GTK4 widgets for TorVeil."""

from __future__ import annotations

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
from gi.repository import Adw, Gtk  # noqa: E402


class StatusOrb(Gtk.Box):
    """The big animated status circle at the top of the window."""

    def __init__(self):
        super().__init__(orientation=Gtk.Orientation.VERTICAL, spacing=14)
        self.set_halign(Gtk.Align.CENTER)

        self.orb = Gtk.Box()
        self.orb.add_css_class("tv-orb")
        self.orb.add_css_class("idle")
        self.orb.set_valign(Gtk.Align.CENTER)
        self.orb.set_halign(Gtk.Align.CENTER)

        self.glyph = Gtk.Label(label="🛡")
        self.glyph.add_css_class("tv-orb-glyph")
        self.orb.append(self.glyph)
        self.append(self.orb)

        self.caption = Gtk.Label(label="Not connected")
        self.caption.add_css_class("tv-orb-caption")
        self.append(self.caption)

        self.progress = Gtk.ProgressBar()
        self.progress.set_size_request(220, -1)
        self.progress.set_visible(False)
        self.append(self.progress)

    def set_state(self, state: str, caption: str):
        for c in ("idle", "starting", "on", "error"):
            self.orb.remove_css_class(c)
        self.orb.add_css_class(state)
        self.caption.set_text(caption)
        glyphs = {"idle": "🛡", "starting": "🔗", "on": "🛡", "error": "⚠"}
        self.glyph.set_text(glyphs.get(state, "🛡"))
        self.progress.set_visible(state == "starting")

    def set_progress(self, fraction: float):
        self.progress.set_fraction(max(0.0, min(1.0, fraction)))


class MetricCard(Gtk.Box):
    """A titled card holding a large value and a small subtitle."""

    def __init__(self, title: str, value: str = "—", icon: str | None = None,
                 mono: bool = False):
        super().__init__(orientation=Gtk.Orientation.VERTICAL, spacing=6)
        self.add_css_class("tv-card")

        head = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        if icon:
            ic = Gtk.Label(label=icon)
            head.append(ic)
        t = Gtk.Label(label=title)
        t.add_css_class("tv-card-title")
        t.set_xalign(0)
        t.set_hexpand(True)
        head.append(t)
        self.append(head)

        self.value = Gtk.Label(label=value)
        self.value.add_css_class("tv-metric")
        if mono:
            self.value.add_css_class("tv-mono")
        self.value.set_xalign(0)
        self.value.set_selectable(True)
        self.value.set_ellipsize(3)  # PANGO_ELLIPSIZE_END
        self.append(self.value)

        self.sub = Gtk.Label(label="")
        self.sub.add_css_class("tv-subtle")
        self.sub.set_xalign(0)
        self.sub.set_visible(False)
        self.append(self.sub)

    def set_value(self, value: str, sub: str | None = None, tone: str | None = None):
        self.value.set_text(value)
        if sub is not None:
            self.sub.set_text(sub)
            self.sub.set_visible(bool(sub))
        if tone is not None:
            for c in ("green", "amber", "red", "grey"):
                self.value.remove_css_class(f"tv-chip-{c}")
            # value keeps its own styling; tone applied as color class
            for c in ("tv-tone-green", "tv-tone-amber", "tv-tone-red"):
                self.value.remove_css_class(c)
            if tone in ("green", "amber", "red"):
                self.value.add_css_class(f"tv-tone-{tone}")


def chip(text: str, tone: str = "grey") -> Gtk.Label:
    lbl = Gtk.Label(label=text)
    lbl.add_css_class("tv-chip")
    lbl.add_css_class(tone)
    return lbl


def link_button(text: str, url: str, icon: str | None = None,
                css: str | None = None) -> Gtk.LinkButton:
    if icon:
        btn = Gtk.LinkButton.new_with_label(url, text)
        btn.add_css_class("flat")
        img = Gtk.Image.new_from_icon_name(icon)
        btn.set_child(_hbox(img, Gtk.Label(label=text)))
    else:
        btn = Gtk.LinkButton.new_with_label(url, text)
    btn.set_tooltip_text(url)
    if css:
        btn.add_css_class(css)
    return btn


def _hbox(*children, spacing=6) -> Gtk.Box:
    b = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=spacing)
    for c in children:
        b.append(c)
    return b
