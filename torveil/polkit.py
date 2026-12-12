"""Make sure a *graphical* polkit agent is running, and request admin rights.

The problem this solves
-----------------------
``pkexec`` needs a **polkit authentication agent** to show the password
window.  Many minimal desktops (Xubuntu/XFCE included) ship the agent but
never launch it, and then ``pkexec`` silently falls back to a *text* prompt on
a terminal that does not exist — so the user sees nothing at all and the
elevation just appears to "never ask".

TorVeil therefore:

1. detects whether an agent is already running (by inspecting ``/proc``),
2. starts the one that is installed if it is not,
3. and, when requested, asks for administrator rights **once** up front so the
   user gets the familiar dialog the moment the app opens.

All of this is unprivileged: the agent is a normal per-session program, and
requesting rights happens through the standard ``pkexec`` action
``org.freedesktop.policykit.exec``.
"""

from __future__ import annotations

import os
import subprocess
from pathlib import Path
from typing import Optional

# Known agents, in the order we prefer them.  All are ordinary, unprivileged
# per-session programs.
AGENT_BINARIES = (
    "/usr/libexec/xfce-polkit",
    "/usr/libexec/polkit-mate-authentication-agent-1",
    "/usr/libexec/polkit-gnome-authentication-agent-1",
    "/usr/lib/policykit-1-gnome/polkit-gnome-authentication-agent-1",
    "/usr/lib/x86_64-linux-gnu/libexec/polkit-kde-authentication-agent-1",
    "/usr/libexec/polkit-kde-authentication-agent-1",
    "/usr/libexec/polkit-gnome-authentication-agent-1",
)

# Substrings that identify an agent process.
AGENT_MARKERS = ("authentication-agent", "xfce-polkit", "polkit-kde")


def _own_pid() -> int:
    return os.getpid()


def _exe_of(pid: str) -> str:
    try:
        return os.readlink(f"/proc/{pid}/exe")
    except OSError:
        return ""


def _cmdline_of(pid: str) -> str:
    try:
        with open(f"/proc/{pid}/cmdline", "rb") as fh:
            return fh.read().replace(b"\0", b" ").decode(errors="ignore").strip()
    except OSError:
        return ""


def policy_installed(action_id: str) -> bool:
    """True if the given polkit action has a .policy file."""
    for directory in ("/usr/share/polkit-1/actions",
                      "/usr/local/share/polkit-1/actions"):
        base = Path(directory)
        if not base.is_dir():
            continue
        for f in base.glob("*.policy"):
            try:
                if f'action id="{action_id}"' in f.read_text(errors="ignore"):
                    return True
            except OSError:
                continue
    return False


def running_agent() -> Optional[str]:
    """Path of a running authentication agent, or ``None``.

    Detection goes through ``/proc`` on purpose: the agent registers itself on
    the *session* bus, which is not reachable from every context the app may
    run in (and a stale ``NameHasOwner`` lookup is unreliable across systems).
    """
    me = _own_pid()
    for pid in os.listdir("/proc"):
        if not pid.isdigit() or int(pid) == me:
            continue
        exe = _exe_of(pid)
        if any(marker in exe for marker in AGENT_MARKERS):
            return exe
        cmd = _cmdline_of(pid).lower()
        # Guard against matching our own helper shell by requiring an
        # absolute agent path in the command line.
        if "authentication-agent" in cmd or "/xfce-polkit" in cmd:
            for part in cmd.split():
                if "authentication-agent" in part or part.endswith("xfce-polkit"):
                    return part
    return None


def available_agent() -> Optional[str]:
    """Path of an installed agent we could start, or ``None``."""
    for path in AGENT_BINARIES:
        if Path(path).exists() and os.access(path, os.X_OK):
            return path
    return None


def ensure_agent(timeout: float = 5.0) -> tuple[bool, str]:
    """Guarantee a graphical agent is running; return (ok, message)."""
    if running_agent():
        return True, "authentication agent already running"

    binary = available_agent()
    if not binary:
        return False, ("no polkit authentication agent is installed — install "
                       "one (e.g. `sudo apt install mate-polkit`) to get a "
                       "password dialog")

    env = dict(os.environ)
    if not env.get("DISPLAY") and not env.get("WAYLAND_DISPLAY"):
        return False, "no graphical session detected for the password dialog"
    env.setdefault("DBUS_SESSION_BUS_ADDRESS",
                   f"unix:path=/run/user/{os.getuid()}/bus")

    try:
        subprocess.Popen(
            [binary],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            stdin=subprocess.DEVNULL, env=env, start_new_session=True)
    except OSError as e:
        return False, f"could not start {binary}: {e}"

    # Give it a moment to come up before we ask for anything.
    import time
    deadline = time.time() + timeout
    while time.time() < deadline:
        if running_agent():
            return True, f"started {Path(binary).name}"
        time.sleep(0.2)
    return True, f"started {Path(binary).name} (still initialising)"


# The branded action installed by install.sh (see assets/*.policy).
ACTION_ID = "io.github.NerdyPrince.TorVeil.admin"


def request_admin(helper_argv: list[str], timeout: float = 300,
                  action_id: str | None = None) -> tuple[bool, str]:
    """Run *helper_argv* as root via ``pkexec``, with an agent guaranteed.

    Returns ``(granted, message)``.  ``granted`` means the command actually ran
    as root; a cancelled or unanswered prompt is a normal, prompt-returning
    ``(False, …)``.
    """
    from . import proc

    ok, msg = ensure_agent()
    if not ok:
        return False, msg

    cmd = ["pkexec"]
    if action_id and policy_installed(action_id):
        # A custom action gives the dialog a clear, branded message.  Passing
        # --action for an action that is not installed makes pkexec refuse
        # outright, so this is gated on the .policy file actually existing.
        cmd += ["--action", action_id]
    r = proc.run([*cmd, *helper_argv], timeout=timeout)
    if r.timed_out:
        return False, ("administrator authentication timed out — no password "
                       "was entered")
    if r.returncode == 0:
        return True, "administrator rights granted"
    if r.returncode in (126, 127):
        return False, ("administrator authentication was cancelled — the "
                       "password dialog was dismissed")
    detail = (r.stderr or r.stdout or "").strip()
    return False, detail or "administrator authentication failed"


def prime(timeout: float = 180) -> tuple[bool, str]:
    """Ask for administrator rights once, as a no-op readiness check.

    Called when the app opens so the password window appears right away rather
    than surfacing later, mid-operation.  Runs TorVeil's named ``admincheck``
    helper (not ``/bin/true``) so the dialog explains what is asking and why,
    and deliberately changes nothing.
    """
    import sys as _sys

    from . import config

    code = ("import sys; sys.path.insert(0, %r); "
            "from torveil.admincheck import main; "
            "sys.exit(main(sys.argv[1:]))" % str(config.PROJECT_ROOT))
    return request_admin([_sys.executable, "-c", code], timeout=timeout,
                         action_id=ACTION_ID)