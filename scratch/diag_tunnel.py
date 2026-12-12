#!/usr/bin/env python3
"""Deep diagnostic for the "tunnel closes by itself" report.

Applies the full tunnel through the real Controller, then every 3 s records:
  * controller state / summary
  * TorManager.proc.poll()  (is the launcher process alive?)
  * TorManager.is_running()
  * pid file contents + /proc/<pid>/cmdline
  * Tor's real pid + cgroup
  * whether the `inet torveil` table is still loaded
  * a real through-tunnel verification

Any change is printed immediately, with the last controller log lines.
"""

from __future__ import annotations

import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from torveil import config, verify  # noqa: E402
from torveil.controller import Controller, Mode  # noqa: E402

DURATION = int(__import__("os").environ.get("MONITOR_SECONDS", "1200"))


def sh(args):
    try:
        return subprocess.run(args, capture_output=True, text=True,
                              timeout=15).stdout.strip()
    except Exception:
        return ""


def nft_present() -> bool:
    """Best-effort, non-blocking: passwordless sudo, else infer from state."""
    try:
        p = subprocess.run(["sudo", "-n", "nft", "list", "table", "inet", "torveil"],
                           capture_output=True, text=True, timeout=8)
        return p.returncode == 0
    except Exception:
        return config.STATE_DIR.joinpath("tunnel_state.json").exists()


def tor_pid() -> int | None:
    out = sh(["pgrep", "-x", "tor"])
    return int(out.splitlines()[0]) if out else None


def main() -> int:
    log = []
    c = Controller(on_log=log.append)
    c.snap.mode = Mode.TUNNEL
    print("[connect] full tunnel…", flush=True)
    c.connect()
    for _ in range(120):
        time.sleep(2)
        if c.snap.state.value in ("connected", "error", "stopped"):
            break
    print(f"[state] {c.snap.state.value} {c.snap.summary!r}", flush=True)
    if c.snap.state.value != "connected":
        for line in log:
            print("   ", line, flush=True)
        return 1

    start = time.time()
    prev = None
    while time.time() - start < DURATION:
        pid = tor_pid()
        cmd = ""
        if pid:
            cmd = Path(f"/proc/{pid}/cmdline").read_bytes().replace(
                b"\0", b" ").decode(errors="replace").strip()[:110]
        row = {
            "state": c.snap.state.value,
            "tunnel": c.snap.tunnel_active,
            "launcher_poll": (c.tor.proc.poll() if c.tor.proc else "None"),
            "is_running": c.tor.is_running(),
            "pidfile": (config.RUN_DIR / "tor.pid").read_text().strip()
            if (config.RUN_DIR / "tor.pid").exists() else "-",
            "torpid": pid,
            "cgroup": c.tor.tor_cgroup,
            "nft": nft_present(),
        }
        el = int(time.time() - start)
        if prev is not None and row != prev:
            print(f"\n[{el:5d}s] *** CHANGE ***", flush=True)
            for k in row:
                if prev.get(k) != row[k]:
                    print(f"        {k}: {prev.get(k)!r} -> {row[k]!r}",
                          flush=True)
            print(f"        tor cmd: {cmd}", flush=True)
            for line in log[-12:]:
                print("        log:", line, flush=True)
            log.clear()
        elif prev is None:
            print(f"[{el:5d}s] baseline {row}", flush=True)
        else:
            v = verify.check_tunnel(timeout=25)
            print(f"[{el:5d}s] ok is_tor={v.is_tor} ip={v.ip} "
                  f"poll={row['launcher_poll']} run={row['is_running']} "
                  f"nft={row['nft']}", flush=True)
        prev = row
        time.sleep(3)

    print("[disconnect]", flush=True)
    c.disconnect()
    time.sleep(6)
    print(f"[done] state={c.snap.state.value} tor={tor_pid()} "
          f"nft={nft_present()}", flush=True)
    for line in log:
        print("   ", line, flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
