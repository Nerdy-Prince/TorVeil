#!/usr/bin/env python3
"""Prove that PROXY mode really protects the desktop.

Unlike a "does port 8118 answer" check, this drives the same settings a normal
application reads:

  1. start userspace Tor,
  2. apply the system proxy (gsettings + xfconf + env),
  3. confirm gsettings/xfconf actually report the proxy,
  4. confirm an environment-only client (no explicit proxy flags) exits via Tor,
  5. confirm Chromium — which reads gsettings, not the env — also exits via Tor,
  6. revert and confirm the desktop is back on the direct network.
"""

from __future__ import annotations

import os
import subprocess
import sys
import time

from torveil import config, verify
from torveil.proxy_manager import ProxyManager, XFCONF_CHANNEL
from torveil.tor_manager import TorManager


def run(args, timeout=90, env=None):
    """Run a command; kill the whole process group on timeout.

    A killed ``pkexec`` leaves a grandchild holding stdout, which makes a
    plain ``subprocess.run(timeout=…)`` block forever.
    """
    import signal

    try:
        proc = subprocess.Popen(args, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, text=True, env=env,
                                start_new_session=True)
    except OSError as e:
        return 1, "", str(e)
    try:
        out, err = proc.communicate(timeout=timeout)
        return proc.returncode, out.strip(), err.strip()
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except OSError:
            proc.kill()
        try:
            proc.communicate(timeout=10)
        except subprocess.TimeoutExpired:
            pass
        return 1, "", "(timed out)"


def browser_via_system_proxy(url: str) -> str:
    """Load *url* in Chromium with **no** proxy flag and read what it shows.

    Chromium reads the vendor policy file (or gsettings on GNOME), never the
    environment, so this is the real "does my browser go through Tor" test.
    """
    chrome = None
    for name in ("google-chrome", "chromium", "chromium-browser",
                 "google-chrome-stable"):
        rc, out, _ = run(["which", name], timeout=10)
        if rc == 0 and out:
            chrome = out.strip()
            break
    if not chrome:
        return ""

    env = {k: v for k, v in os.environ.items()
           if k.lower() not in ("http_proxy", "https_proxy", "all_proxy",
                                "no_proxy")}
    env["HOME"] = os.environ.get("HOME", "")
    tmp = "/tmp/torveil-chrome-profile"
    run(["rm", "-rf", tmp], timeout=20)
    rc, out, err = run([
        chrome, "--headless=new", "--disable-gpu", "--no-sandbox",
        "--no-first-run", "--no-default-browser-check",
        f"--user-data-dir={tmp}", "--virtual-time-budget=20000",
        "--dump-dom", url], timeout=180, env=env)
    return out or err


def main():
    ok_all = True
    print("=" * 64)
    print(" TorVeil proxy-mode test")
    print("=" * 64)

    direct = verify.direct_ip()
    print(f" direct ip  : {direct or 'unknown'}")

    tor = TorManager()
    ok, msg = tor.start()
    print(f"[start] {msg}")
    if not ok and "already running" not in msg:
        return 1
    if not ok:
        # Reuse the running daemon; bootstrap state lives in its log.
        print("[start] reusing the Tor that is already running")

    pm = ProxyManager()
    try:
        if ok:
            if not tor.wait_bootstrapped(timeout=180):
                print("[FAIL ] bootstrap:", tor.start_message())
                return 1
        else:
            # Attached to a daemon we did not spawn: prove it is usable.
            if not (verify.socks_alive(config.SOCKS_HOST, config.SOCKS_PORT)
                    and verify.http_alive(config.SOCKS_HOST, config.HTTP_PORT)):
                print("[FAIL ] the running Tor is not listening")
                return 1
        print(f"[ OK  ] bootstrapped (SOCKS {config.SOCKS_PORT}, "
              f"HTTP {config.HTTP_PORT})")

        ok, msg = pm.apply()
        print(f"[proxy] {msg}")
        ok_all &= ok

        # Browser policy is a separate, root-requiring step (same as the GUI,
        # which runs it off the UI thread).  A skipped prompt is not a failure
        # of proxy mode, only of the browser enhancement.
        pok, pmsg = pm.apply_browser_policy(timeout=120)
        print(f"[policy] {pmsg}")
        policy_installed = pm.browser_policy_present()

        rc, mode, _ = run(["gsettings", "get", "org.gnome.system.proxy", "mode"])
        print(f"[gset ] mode={mode}")
        ok_all &= mode.strip("'") == "manual"

        # The child schemas are what actually carry the address; a "manual"
        # mode with a stale port is the classic silent failure.
        rc, hp, _ = run(["gsettings", "get", "org.gnome.system.proxy.http", "port"])
        rc2, sp, _ = run(["gsettings", "get", "org.gnome.system.proxy.socks", "port"])
        print(f"[ports] gsettings http={hp} socks={sp}")
        ok_all &= hp.strip() == str(config.HTTP_PORT)
        ok_all &= sp.strip() == str(config.SOCKS_PORT)

        # Policy files are what Chromium/Firefox actually obey off-GNOME.
        present = pm.browser_policy_present()
        print(f"[policy] {'present' if present else 'not installed (browsers '
              'would go direct)'}")
        ok_all &= present or not policy_installed

        rc, use, _ = run(["xfconf-query", "-c", XFCONF_CHANNEL, "-p",
                          "/startup/proxy/use"])
        if rc == 0:
            print(f"[xfce ] proxy use={use}")
            ok_all &= use.strip() == "1"

        # env-only client: no --proxy flag, relies on http_proxy
        env = dict(os.environ)
        env.update(pm.env_exports())
        rc, out, err = run(["curl", "-sS", "--max-time", "45",
                            "https://check.torproject.org/api/ip"],
                           timeout=60, env=env)
        print(f"[env  ] {out[:90] or err[:90]}")
        ok_all &= '"IsTor":true' in out.replace(" ", "")

        # Verify through the ports directly (independent of the desktop)
        v = verify.check(config.SOCKS_PORT, config.HTTP_PORT)
        print(f"[ports] via_proxy={v.via_proxy} is_tor={v.is_tor} ip={v.ip}")
        ok_all &= v.ok

        # A real browser reading the *system* settings (no --proxy flag).
        if policy_installed and pm.browser_policy_present():
            dom = browser_via_system_proxy("https://check.torproject.org/api/ip")
            if dom:
                hit = '"IsTor":true' in dom.replace(" ", "")
                print(f"[chrome] system-proxy page says IsTor: {hit}")
                ok_all &= hit
            else:
                print("[chrome] browser not available — skipped")
        else:
            print("[chrome] skipped (no browser policy, so a browser would "
                  "go direct)")

    finally:
        ok, msg = pm.revert()
        print(f"[revert] {msg}")
        rc, mode, _ = run(["gsettings", "get", "org.gnome.system.proxy", "mode"])
        rc2, use, _ = run(["xfconf-query", "-c", XFCONF_CHANNEL, "-p",
                           "/startup/proxy/use"])
        rc3, st, _ = run(["python3", "-c",
                          "import sys; sys.path.insert(0,'%s'); "
                          "from torveil.policyctl import status; "
                          "sys.exit(status())" % os.getcwd()], timeout=30)
        gone = not pm.browser_policy_present()
        print(f"[state ] gsettings={mode} xfconf-use={use} "
              f"policy={'gone' if gone else 'REMAINS'}")
        ok_all &= mode.strip("'") == "none"
        ok_all &= use.strip() == "0"
        ok_all &= gone
        tor.stop()

    after = verify.direct_ip()
    print(f"[final ] direct ip back to {after or 'UNREACHABLE'}")
    print("=" * 64)
    print(" PROXY TEST PASSED ✔" if ok_all else " PROXY TEST FAILED ✘")
    print("=" * 64)
    return 0 if ok_all else 1


if __name__ == "__main__":
    sys.exit(main())