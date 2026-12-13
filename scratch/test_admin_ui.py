"""Headless GTK smoke test for the admin-rights UI additions.

Runs the real MainWindow under Xvfb, then:
  * asserts the new admin button + banner exist,
  * verifies _set_admin_state toggles the banner and button label,
  * verifies the "Relinquish admin rights" menu path does not crash.
"""
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "torveil"))

import gi  # noqa: E402
gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
from gi.repository import Adw, GLib  # noqa: E402

Adw.init()

from torveil.window import MainWindow  # noqa: E402


def run():
    app = Adw.Application(application_id="io.github.NerdyPrince.TorVeilTest")
    results = {}

    def on_activate(a):
        win = MainWindow(a)
        results["admin_btn"] = hasattr(win, "admin_btn")
        results["admin_band"] = hasattr(win, "admin_band")
        results["btn_label0"] = win._admin_button_text()

        # Grant -> banner hidden, label changes.
        win._set_admin_state(True, "ok")
        results["granted_label"] = win._admin_button_text()
        results["granted_revealed"] = win.admin_band.get_revealed()

        # Not granted -> banner shown, label back.
        win._set_admin_state(False, "")
        results["nogrant_label"] = win._admin_button_text()
        results["nogrant_revealed"] = win.admin_band.get_revealed()

        # Menu action should not crash even without a helper running.
        win._relinquish_admin()

        # The country + gateway + mode widgets must still be present.
        results["country_drop"] = hasattr(win, "country_drop")
        results["gateway_box"] = hasattr(win, "gateway_box")
        results["mode_btns"] = all(hasattr(win, n) for n in
                                   ("mode_group", "mode_tunnel", "mode_gateway"))

        a.quit()

    app.connect("activate", on_activate)
    # Safety timeout so the test can never hang.
    GLib.timeout_add_seconds(15, lambda: (app.quit(), False)[1])
    app.run([])

    print("admin_btn present      :", results.get("admin_btn"))
    print("admin_band present     :", results.get("admin_band"))
    print("granted -> revealed    :", results.get("granted_revealed"), "(want False)")
    print("granted label           :", repr(results.get("granted_label")))
    print("no-grant -> revealed   :", results.get("nogrant_revealed"), "(want True)")
    print("no-grant label         :", repr(results.get("nogrant_label")))
    print("country dropdown       :", results.get("country_drop"))
    print("gateway box            :", results.get("gateway_box"))
    print("mode buttons           :", results.get("mode_btns"))

    ok = (results.get("admin_btn") and results.get("admin_band")
          and results.get("granted_revealed") is False
          and results.get("nogrant_revealed") is True
          and "Administrator rights granted" == results.get("granted_label")
          and "Grant administrator rights" == results.get("nogrant_label")
          and results.get("country_drop") and results.get("gateway_box")
          and results.get("mode_btns"))
    print("GUI ADMIN-RIGHTS TEST PASSED ✔" if ok else "GUI TEST FAILED ✘")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(run())
