"""Small process helper shared by the privileged paths.

Why this exists
---------------
``subprocess.run(..., timeout=N)`` only kills the *direct* child. When that
child is ``pkexec``, the real work happens in a grandchild which keeps the
stdout pipe open — so after the timeout the read still blocks and the caller
hangs forever. That is exactly how a dismissed authentication prompt used to
freeze TorVeil at "Connecting…".

The helper below runs the command in its own session and kills the whole
process group on timeout, so a timeout is always a real, prompt-returning
timeout.
"""

from __future__ import annotations

import os
import signal
import subprocess


class Result:
    def __init__(self, returncode: int, stdout: str, stderr: str, timed_out: bool):
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr
        self.timed_out = timed_out

    @property
    def ok(self) -> bool:
        return self.returncode == 0 and not self.timed_out


def run(args: list[str], timeout: float = 60, env: dict | None = None) -> Result:
    """Run *args*, returning a :class:`Result`; never blocks past *timeout*."""
    try:
        proc = subprocess.Popen(
            args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            env=env, start_new_session=True)
    except OSError as e:
        return Result(1, "", str(e), False)

    try:
        out, err = proc.communicate(timeout=timeout)
        return Result(proc.returncode, out or "", err or "", False)
    except subprocess.TimeoutExpired:
        _kill_group(proc)
        try:
            out, err = proc.communicate(timeout=10)
        except subprocess.TimeoutExpired:
            out, err = "", ""
        return Result(-9, out or "", err or "", True)


def _kill_group(proc: subprocess.Popen) -> None:
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except OSError:
        try:
            proc.kill()
        except OSError:
            pass