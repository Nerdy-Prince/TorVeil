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


# The branded action installed by install.sh (see assets/*.policy).  pkexec
# selects it *automatically* by matching the program it is asked to run
# against the action's ``org.freedesktop.policykit.exec.path`` annotation —
# there is no command-line flag for it.
ACTION_ID = "io.github.NerdyPrince.TorVeil.admin"

_ACTION_FLAG_CACHE: Optional[bool] = None


def pkexec_supports_action_flag() -> bool:
    """True only if this ``pkexec`` really implements ``--action``.

    This is the bug that made "the password window never opens": the code
    used to *always* pass ``--action <id>``, but pkexec 127 — the current
    version on Ubuntu 26.04 — has no such option.  It treats ``--action`` as
    the **program to run** and dies with
    ``Cannot run program --action: No such file or directory`` (rc 127),
    which the caller then reported as "authentication cancelled".  The dialog
    was never even attempted.

    pkexec picks the branded action by itself from the installed annotation,
    so when this returns ``False`` we simply run ``pkexec <program> …``.
    """
    global _ACTION_FLAG_CACHE
    if _ACTION_FLAG_CACHE is not None:
        return _ACTION_FLAG_CACHE
    supported = False
    try:
        p = subprocess.run(["pkexec", "--help"], capture_output=True,
                           text=True, timeout=5)
        supported = "--action" in (p.stdout + p.stderr)
    except (OSError, subprocess.SubprocessError):
        supported = False
    _ACTION_FLAG_CACHE = supported
    return supported


def request_admin(helper_argv: list[str], timeout: float = 300,
                  action_id: str | None = None) -> tuple[bool, str]:
    """Run *helper_argv* as root via ``pkexec``, with an agent guaranteed.

    Returns ``(granted, message)``.  ``granted`` means the command actually ran
    as root; a cancelled or unanswered prompt is a normal, prompt-returning
    ``(False, …)``.

    Branding: the dialog is titled by our ``.policy`` action, which pkexec
    matches through the ``exec.path`` annotation on ``/usr/bin/python3`` (the
    interpreter every TorVeil helper runs under).  ``action_id`` is therefore
    informational — it is only turned into a ``--action`` flag on the rare
    pkexec that actually supports one.
    """
    from . import proc

    ok, msg = ensure_agent()
    if not ok:
        return False, msg

    cmd = ["pkexec"]
    if (action_id and policy_installed(action_id)
            and pkexec_supports_action_flag()):
        cmd += ["--action", action_id]
    r = proc.run([*cmd, *helper_argv], timeout=timeout)
    if r.timed_out:
        return False, ("administrator authentication timed out — no password "
                       "was entered")
    if r.returncode == 0:
        return True, "administrator rights granted"
    detail = (r.stderr or r.stdout or "").strip()
    if r.returncode == 126:
        return False, ("administrator authentication was cancelled — the "
                       "password dialog was dismissed")
    if r.returncode == 127:
        # pkexec could not start the helper at all (e.g. a missing
        # interpreter).  Do not mis-report this as a cancellation.
        return False, ("could not start the privileged helper: "
                       + (detail or "pkexec returned 127"))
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


def start_helperd(timeout: float = 180) -> tuple[bool, str]:
    """Ask for admin rights once and start the long-lived root helper.

    This is the *single* password prompt the user sees when they open TorVeil.
    The helper is detached into its own session (double fork) so it outlives
    the ``pkexec`` call and serves the app for the rest of the session; the
    tunnel then needs no further prompts.  Falls back cleanly if the user
    cancels — the caller keeps working in one-shot ``pkexec`` mode.
    """
    import sys as _sys

    from . import config, helperd

    if helperd.running(str(config.STATE_DIR)):
        return True, "administrator helper already running"

    root = str(config.PROJECT_ROOT)
    uid = os.getuid()
    state = str(config.STATE_DIR)
    watch = os.getpid()
    # Double-fork so the daemon is reparented to init and survives this call.
    # It also watches our pid and exits on its own if the app goes away, so no
    # root process is ever left behind.
    code = (
        "import os, sys\n"
        "sys.path.insert(0, %r)\n"
        "if os.fork() > 0: os._exit(0)\n"
        "os.setsid()\n"
        "if os.fork() > 0: os._exit(0)\n"
        "d = os.open(os.devnull, os.O_RDWR)\n"
        "os.dup2(d, 0); os.dup2(d, 1); os.dup2(d, 2)\n"
        "from torveil.helperd import main\n"
        "sys.exit(main(['serve', '--uid', %r, '--state-dir', %r, "
        "'--watch-pid', %r]))\n"
        % (root, str(uid), state, str(watch)))

    granted, msg = request_admin([_sys.executable, "-c", code],
                                 timeout=timeout, action_id=ACTION_ID)
    if not granted:
        return False, msg

    # The pkexec call returns as soon as the daemon detaches; wait for its
    # socket to come up so the caller can rely on it immediately.
    import time
    deadline = time.time() + 8.0
    while time.time() < deadline:
        if helperd.running(state):
            return True, "administrator helper ready"
        time.sleep(0.2)
    return False, ("administrator rights were granted, but the background "
                   "helper did not start — falling back to asking again when "
                   "needed")


def ensure_helperd(timeout: float = 180) -> tuple[bool, str]:
    """Make sure the root helper is up, prompting once if it is not."""
    from . import config, helperd

    if helperd.running(str(config.STATE_DIR)):
        return True, "administrator helper running"
    return start_helperd(timeout=timeout)