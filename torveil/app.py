"""Application entry point."""

from __future__ import annotations

import signal
import sys

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
from gi.repository import Adw, Gdk, GLib, Gio, Gtk  # noqa: E402

from . import brand, config


class TorVeilApp(Adw.Application):
    def __init__(self):
        super().__init__(application_id=brand.APP_ID,
                         flags=Gio.ApplicationFlags.DEFAULT_FLAGS)
        self.set_resource_base_path(None)

    def do_activate(self):
        from .window import MainWindow
        win = self.props.active_window
        if not win:
            win = MainWindow(self)
        win.present()

    def do_startup(self):
        Adw.Application.do_startup(self)
        config.ensure_dirs()

        # Window / app icon (works whether or not the icon theme is installed).
        icon = config.PROJECT_ROOT / "torveil" / "assets" / "torveil.png"
        try:
            if icon.exists():
                Gtk.IconTheme.get_for_display(
                    Gdk.Display.get_default()
                ).add_search_path(str(icon.parent))
        except Exception:
            pass
        try:
            Gtk.Window.set_default_icon_name("torveil")
        except Exception:
            pass

        style = Adw.StyleManager.get_default()
        style.set_color_scheme(Adw.ColorScheme.DEFAULT)

        self._install_signal_guards()

    def _install_signal_guards(self):
        """Revert the system proxy if we're killed by a signal.

        SIGKILL cannot be caught, which is why proxy_manager also keeps a
        state file and the app reverts on next launch if it finds one.
        """
        def handler(signum, frame):
            from .proxy_manager import ProxyManager
            try:
                ProxyManager().revert()
            except Exception:
                pass
            GLib.idle_add(self.quit)

        for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
            try:
                signal.signal(sig, handler)
            except (ValueError, OSError):
                pass


def _cleanup_stale_policy_in_background():
    """Remove a leftover browser policy without blocking startup."""
    try:
        import subprocess
        import threading

        from . import config
        from .policyctl import CHROME_POLICY_DIRS, CHROME_POLICY_FILE

        present = any((d / CHROME_POLICY_FILE).exists()
                      for d in CHROME_POLICY_DIRS)
        if not present:
            return

        def _run():
            code = ("import sys; sys.path.insert(0, %r); "
                    "from torveil.policyctl import main; "
                    "sys.exit(main(sys.argv[1:]))" % str(config.PROJECT_ROOT))
            try:
                subprocess.run(["pkexec", sys.executable, "-c", code, "off"],
                               capture_output=True, timeout=180)
            except (OSError, subprocess.SubprocessError):
                pass

        threading.Thread(target=_run, daemon=True).start()
    except Exception:
        pass


def _cleanup_stale_tunnel_in_background():
    """Remove a leftover firewall table/state from a previous crash.

    The detached root monitor normally cleans up after the app, but if the
    whole session died (logout, power loss of the monitor, another root tool)
    a table or a state file could still be around.  Removing it here makes the
    *next* launch self-healing instead of leaving the machine black-holed.
    """
    try:
        import threading

        from . import config
        state = config.STATE_DIR / "tunnel_state.json"
        sup = config.STATE_DIR / "tunnel_supervisor.pid"
        if not state.exists() and not sup.exists():
            return

        def _run():
            from .tunnel import TunnelManager
            try:
                TunnelManager().revert()
            except Exception:
                pass

        threading.Thread(target=_run, daemon=True).start()
    except Exception:
        pass


def main(argv=None):
    # If a previous run died without cleanup, undo what we can *without*
    # blocking: gsettings/xfconf/env are instant, but the browser policy needs
    # root.  Prompting for a password before the window even appears looks like
    # "the app won't start", so the policy is only cleaned up in the
    # background, and only when a policy is actually present.
    try:
        from .proxy_manager import ProxyManager
        pm = ProxyManager()
        if pm.is_active():
            pm.revert()
    except Exception:
        pass
    _cleanup_stale_policy_in_background()
    _cleanup_stale_tunnel_in_background()

    app = TorVeilApp()
    return app.run(argv if argv is not None else sys.argv)


if __name__ == "__main__":
    sys.exit(main())
