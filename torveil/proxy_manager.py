"""System proxy mode — no root required.

Applies / reverts a system-wide proxy pointing at the local Tor SOCKS5
(9050) and HTTP CONNECT (8118) ports, using every lever available to a
normal user:

* ``gsettings`` (org.gnome.system.proxy) — covers GLib/GNOME/GTK apps,
  Firefox (via its "use system proxy" setting) and much more.
* ``~/.config/environment.d/torveil.conf`` — picked up by systemd user
  services and future desktop sessions.
* ``~/.profile`` / ``~/.bash_profile`` sourced block — covers login shells.
* A live "session" export file that the app's own launcher/tray uses.

Everything we touch is recorded in a state file so revert is exact and
idempotent, even across crashes.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Optional

from . import config, polkit, proc

PROXY_STATE_FILE = config.STATE_DIR / "proxy_state.json"
ENV_FILE = config.CONFIG_DIR / "proxy.env"
ENVIRONMENT_D = Path.home() / ".config" / "environment.d" / "torveil.conf"

# XFCE keeps its own proxy settings (xfconf), which is what Thunar, Xfce
# terminal helpers and "use system proxy" apps actually read on Xubuntu.
# gsettings is invisible to them, so we must set both.
XFCONF_CHANNEL = "xfce4-session"
XFCONF_PROXY_KEYS = ("/startup/proxy/type", "/startup/proxy/use",
                     "/startup/proxy/host", "/startup/proxy/port",
                     "/startup/proxy/ignore-hosts")

# Marker lines we manage inside shell rc files.
RC_BEGIN = "# >>> TorVeil proxy >>>"
RC_END = "# <<< TorVeil proxy <<<"


def _run(args: list[str]) -> tuple[int, str]:
    try:
        p = subprocess.run(args, capture_output=True, text=True, timeout=10)
        return p.returncode, (p.stdout + p.stderr).strip()
    except (OSError, subprocess.SubprocessError) as e:
        return 1, str(e)


def _have(cmd: str) -> bool:
    return shutil.which(cmd) is not None


class ProxyManager:
    """Manages the system-level proxy settings."""

    def __init__(self, socks_host=config.SOCKS_HOST, socks_port=config.SOCKS_PORT,
                 http_host=config.SOCKS_HOST, http_port=config.HTTP_PORT,
                 use_http=True):
        self.socks_host = socks_host
        self.socks_port = socks_port
        self.http_host = http_host
        self.http_port = http_port
        self.use_http = use_http

    # -- public -------------------------------------------------------------
    def is_active(self) -> bool:
        return PROXY_STATE_FILE.exists()

    def status(self) -> dict:
        if not self.is_active():
            return {"active": False}
        try:
            return {"active": True, **json.loads(PROXY_STATE_FILE.read_text())}
        except (OSError, json.JSONDecodeError):
            return {"active": False}

    def apply(self) -> tuple[bool, str]:
        config.ensure_dirs()
        prev = self._capture_previous()
        PROXY_STATE_FILE.write_text(json.dumps(prev, indent=2))

        results = []
        results.append(self._apply_gsettings())
        results.append(self._apply_xfconf())
        results.append(self._apply_environment_d())
        results.append(self._apply_shell_rc())
        self._write_env_file()

        # The proxy is genuinely useful if any desktop mechanism took hold;
        # env-var fallbacks never decide success on their own.  (The browser
        # policy needs root and is applied separately, off the UI thread.)
        desktop_ok = results[0][0] or results[1][0]
        ok = desktop_ok and all(r[0] for r in results[2:])
        msg = "; ".join(r[1] for r in results)
        return ok, msg

    def apply_browser_policy(self, timeout: float = 120) -> tuple[bool, str]:
        """Install the Chrome/Firefox policy — separate because it needs root.

        This must never block a connect: an unanswered polkit prompt used to
        freeze the UI at "Connecting…".  Callers run it on a worker thread and
        treat failure as a degraded (not fatal) result.
        """
        return self._elevate_policy("on", timeout)

    def revert(self, browser_policy: bool = True) -> tuple[bool, str]:
        results = []
        results.append(self._revert_gsettings())
        results.append(self._revert_xfconf())
        results.append(self._revert_environment_d())
        results.append(self._revert_shell_rc())
        if browser_policy:
            results.append(self._revert_browser_policy())
        try:
            ENV_FILE.unlink()
        except OSError:
            pass
        try:
            PROXY_STATE_FILE.unlink()
        except OSError:
            pass
        ok = all(r[0] for r in results)
        return ok, "; ".join(r[1] for r in results)

    def env_exports(self) -> dict[str, str]:
        """Environment variables that force proxy use in a spawned process."""
        if not self.use_http:
            return {
                "ALL_PROXY": f"socks5h://{self.socks_host}:{self.socks_port}",
                "all_proxy": f"socks5h://{self.socks_host}:{self.socks_port}",
            }
        return {
            "http_proxy": f"http://{self.http_host}:{self.http_port}",
            "https_proxy": f"http://{self.http_host}:{self.http_port}",
            "HTTP_PROXY": f"http://{self.http_host}:{self.http_port}",
            "HTTPS_PROXY": f"http://{self.http_host}:{self.http_port}",
            "ALL_PROXY": f"socks5h://{self.socks_host}:{self.socks_port}",
            "all_proxy": f"socks5h://{self.socks_host}:{self.socks_port}",
        }

    # -- previous state -----------------------------------------------------
    # gsettings child schemas are *dotted*: org.gnome.system.proxy.http,
    # org.gnome.system.proxy.https, org.gnome.system.proxy.socks.  Using
    # ("org.gnome.system.proxy", "http", "host") silently fails, which left
    # mode=manual with stale/empty host+port — the classic "proxy is on but
    # nothing loads" bug.
    _GSETTINGS_KEYS = (
        ("org.gnome.system.proxy", "mode"),
        ("org.gnome.system.proxy", "ignore-hosts"),
        ("org.gnome.system.proxy.http", "host"),
        ("org.gnome.system.proxy.http", "port"),
        ("org.gnome.system.proxy.https", "host"),
        ("org.gnome.system.proxy.https", "port"),
        ("org.gnome.system.proxy.socks", "host"),
        ("org.gnome.system.proxy.socks", "port"),
    )

    def _capture_previous(self) -> dict:
        prev: dict = {"gsettings": {}, "xfconf": {}, "created_at": None}
        if _have("gsettings"):
            for schema, key in self._GSETTINGS_KEYS:
                rc, out = _run(["gsettings", "get", schema, key])
                if rc == 0:
                    prev["gsettings"][f"{schema}|{key}"] = out
        if _have("xfconf-query"):
            for key in XFCONF_PROXY_KEYS:
                rc, out = _run(["xfconf-query", "-c", XFCONF_CHANNEL,
                                "-p", key])
                prev["xfconf"][key] = out if rc == 0 else None
        return prev

    # -- gsettings ----------------------------------------------------------
    def _gset(self, schema: str, key: str, value: str) -> tuple[int, str]:
        return _run(["gsettings", "set", schema, key, value])

    def _apply_gsettings(self) -> tuple[bool, str]:
        if not _have("gsettings"):
            return True, "gsettings not available (skipped)"
        # Everything routed through the Tor HTTP tunnel port (Tor speaks
        # HTTP CONNECT); SOCKS is set too for apps that prefer it.
        steps = [
            ("org.gnome.system.proxy", "mode", "manual"),
            ("org.gnome.system.proxy.http", "host", self.http_host),
            ("org.gnome.system.proxy.http", "port", str(self.http_port)),
            ("org.gnome.system.proxy.https", "host", self.http_host),
            ("org.gnome.system.proxy.https", "port", str(self.http_port)),
            ("org.gnome.system.proxy.socks", "host", self.socks_host),
            ("org.gnome.system.proxy.socks", "port", str(self.socks_port)),
            # localhost and the LAN never go back into Tor.
            ("org.gnome.system.proxy", "ignore-hosts",
             "['localhost', '127.0.0.0/8', '::1', '10.0.0.0/8', "
             "'172.16.0.0/12', '192.168.0.0/16']"),
        ]
        failures = []
        for schema, key, value in steps:
            rc, out = self._gset(schema, key, value)
            if rc != 0:
                failures.append(f"{schema}.{key}: {out}")
        if failures:
            return False, "gsettings failed — " + "; ".join(failures)
        return True, "gsettings applied"

    def _revert_gsettings(self) -> tuple[bool, str]:
        if not _have("gsettings"):
            return True, "gsettings not available (skipped)"
        # Restore whatever the user had before, then make sure we are off.
        prev = self.status().get("gsettings", {}) if self.is_active() else {}
        self._gset("org.gnome.system.proxy", "mode", "none")
        for field in ("mode", "ignore-hosts"):
            old = prev.get(f"org.gnome.system.proxy|{field}")
            if old:
                self._gset("org.gnome.system.proxy", field, old)
        for sub in ("http", "https", "socks"):
            for key in ("host", "port"):
                old = prev.get(f"org.gnome.system.proxy.{sub}|{key}")
                if old:
                    self._gset(f"org.gnome.system.proxy.{sub}", key, old)
        return True, "gsettings reverted"

    # -- xfconf (Xubuntu/XFCE) ---------------------------------------------
    def _xfset(self, key: str, value: str) -> tuple[int, str]:
        # -n avoids creating the property if it did not exist.
        return _run(["xfconf-query", "-c", XFCONF_CHANNEL, "-p", key,
                     "-n", "-t", "string" if not value.isdigit() else "int",
                     "-s", value])

    def _apply_xfconf(self) -> tuple[bool, str]:
        if not _have("xfconf-query"):
            return True, "xfconf not available (skipped)"
        # type 2 == HTTP proxy in XFCE's dialog; port is the HTTP tunnel.
        self._xfset("/startup/proxy/type", "2")
        self._xfset("/startup/proxy/host", self.http_host)
        self._xfset("/startup/proxy/port", str(self.http_port))
        # localhost and the LAN must stay direct.
        _run(["xfconf-query", "-c", XFCONF_CHANNEL, "-p",
              "/startup/proxy/ignore-hosts", "-n", "-t", "string", "-s",
              "localhost,127.0.0.1,::1,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16"])
        rc, out = _run(["xfconf-query", "-c", XFCONF_CHANNEL, "-p",
                        "/startup/proxy/use", "-n", "-t", "int", "-s", "1"])
        if rc != 0:
            return False, f"xfconf: {out}"
        return True, "xfconf proxy enabled"

    def _revert_xfconf(self) -> tuple[bool, str]:
        if not _have("xfconf-query"):
            return True, "xfconf not available (skipped)"
        _run(["xfconf-query", "-c", XFCONF_CHANNEL, "-p",
              "/startup/proxy/use", "-n", "-t", "int", "-s", "0"])
        return True, "xfconf proxy disabled"

    # -- environment.d ------------------------------------------------------
    def _apply_environment_d(self) -> tuple[bool, str]:
        try:
            ENVIRONMENT_D.parent.mkdir(parents=True, exist_ok=True)
            lines = ["# Managed by TorVeil — system-wide Tor proxy."]
            for k, v in self.env_exports().items():
                lines.append(f'{k}="{v}"')
            ENVIRONMENT_D.write_text("\n".join(lines) + "\n")
            return True, "environment.d written"
        except OSError as e:
            return False, f"environment.d failed: {e}"

    def _revert_environment_d(self) -> tuple[bool, str]:
        try:
            ENVIRONMENT_D.unlink()
        except OSError:
            pass
        return True, "environment.d removed"

    # -- shell rc block -----------------------------------------------------
    def _shell_rc_files(self) -> list[Path]:
        home = Path.home()
        return [home / ".profile", home / ".bash_profile", home / ".bashrc"]

    def _apply_shell_rc(self) -> tuple[bool, str]:
        block = [RC_BEGIN]
        for k, v in self.env_exports().items():
            block.append(f'export {k}="{v}"')
        block.append(RC_END)
        text = "\n".join(block)
        for rc in self._shell_rc_files():
            if rc.exists() or rc.name == ".profile":
                try:
                    content = rc.read_text() if rc.exists() else ""
                    if RC_BEGIN in content:
                        # replace existing block
                        start = content.index(RC_BEGIN)
                        end = content.index(RC_END) + len(RC_END)
                        content = content[:start] + text + content[end:]
                    else:
                        content = content.rstrip() + "\n\n" + text + "\n"
                    rc.write_text(content)
                except OSError:
                    continue
        return True, "shell rc updated"

    def _revert_shell_rc(self) -> tuple[bool, str]:
        for rc in self._shell_rc_files():
            if not rc.exists():
                continue
            try:
                content = rc.read_text()
                if RC_BEGIN in content and RC_END in content:
                    start = content.index(RC_BEGIN)
                    end = content.index(RC_END) + len(RC_END)
                    content = (content[:start].rstrip() + "\n" +
                               content[end:].lstrip("\n"))
                    rc.write_text(content)
            except OSError:
                continue
        return True, "shell rc reverted"

    # -- browser policy (needs root) ---------------------------------------
    def _elevate_policy(self, action: str, timeout: float = 120) -> tuple[bool, str]:
        """Run policyctl through pkexec so Chrome/Firefox honour the proxy.

        Chromium and Firefox ignore ``org.gnome.system.proxy`` on XFCE, so a
        policy file is the only way to make the browser actually use Tor.
        Without admin rights we degrade gracefully and say so.
        """
        if not _have("pkexec"):
            return True, "browser policy skipped (no pkexec)"

        # Never raise an authentication dialog for a no-op.
        if action == "off" and not self.browser_policy_present():
            return True, "browser policy already absent"
        if action == "on" and self.browser_policy_present():
            return True, "browser policy already installed"

        # Preferred: reuse the launch-time authorisation via the root helper
        # (no second password prompt).
        from . import helperd
        if helperd.running(str(config.STATE_DIR)):
            if action == "on":
                ok, reply = helperd.call(
                    "policy_on", timeout=int(timeout),
                    host=self.http_host, port=self.http_port,
                    socks=self.socks_port)
            else:
                ok, reply = helperd.call("policy_off", timeout=int(timeout))
            if ok and reply.get("ok"):
                return True, ("browser policy applied" if action == "on"
                              else "browser policy removed")
            if ok:
                return True, ("browser policy skipped (%s)"
                              % reply.get("error", "helper error"))

        code = ("import sys; sys.path.insert(0, %r); "
                "from torveil.policyctl import main; sys.exit(main(sys.argv[1:]))"
                % str(config.PROJECT_ROOT))
        helper = [sys.executable, "-c", code, action]
        if action == "on":
            helper += ["--host", self.http_host, "--port", str(self.http_port),
                       "--socks", str(self.socks_port)]

        # polkit.request_admin guarantees a graphical agent (starting one if
        # the desktop forgot to) and returns promptly on cancel/timeout.
        granted, msg = polkit.request_admin(helper, timeout=timeout)
        if granted:
            return True, ("browser policy applied" if action == "on"
                          else "browser policy removed")
        return True, f"browser policy skipped ({msg})"

    def _apply_browser_policy(self) -> tuple[bool, str]:
        return self._elevate_policy("on")

    def _revert_browser_policy(self) -> tuple[bool, str]:
        return self._elevate_policy("off")

    @staticmethod
    def browser_policy_present() -> bool:
        """True if any of our policy files exists (checked without root)."""
        try:
            from .policyctl import (CHROME_POLICY_DIRS, CHROME_POLICY_FILE,
                                    FIREFOX_KEY, FIREFOX_POLICY_DIR,
                                    SNAP_FIREFOX_POLICY_DIRS)
        except Exception:
            return False
        if any((d / CHROME_POLICY_FILE).exists() for d in CHROME_POLICY_DIRS):
            return True
        targets = [FIREFOX_POLICY_DIR / "policies.json"]
        targets += [d / "policies.json" for d in SNAP_FIREFOX_POLICY_DIRS]
        for target in targets:
            try:
                data = json.loads(target.read_text())
                if FIREFOX_KEY in data.get("policies", {}):
                    return True
            except (OSError, json.JSONDecodeError, AttributeError):
                continue
        return False

    def revert_browser_policy_async(self, timeout: float = 120) -> tuple[bool, str]:
        """Remove the browser policy, tolerating a cancelled password prompt."""
        try:
            return self._elevate_policy("off", timeout)
        except Exception as e:
            return True, f"browser policy left in place: {e}"

    # -- env file for launchers --------------------------------------------
    def _write_env_file(self):
        lines = [f'{k}="{v}"' for k, v in self.env_exports().items()]
        ENV_FILE.write_text("\n".join(lines) + "\n")
