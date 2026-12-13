"""End-to-end test of the torveil.helperd socket protocol (no root needed).

We run the real HelperServer in a background thread, but monkeypatch:
  * os.geteuid -> 0 (so serve() accepts to run),
  * the privileged tunnel/policy calls -> recorders.
The client side (helperd.call / running) is exercised for real over the
UNIX socket, including the SO_PEERCRED check.
"""
import os
import sys
import tempfile
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
os.environ["TORVEIL_STATE_DIR"] = tempfile.mkdtemp(prefix="tv-helper-")

from torveil import helperd  # noqa: E402

CALLS = []


class FakeTunnelCtl:
    TABLE = "torveil"

    @staticmethod
    def apply(**kw):
        CALLS.append(("apply", kw))
        return 0

    @staticmethod
    def run_monitor(**kw):
        CALLS.append(("monitor", {"app_pid": kw.get("app_pid")}))
        ev = kw.get("stop_event")
        while ev is not None and not ev.wait(0.2):
            pass
        return 0


class FakeTunnelCtlModule:
    tunnelctl = FakeTunnelCtl


def fake_import():
    pass


def main():
    # Patch the pieces the server imports lazily.
    import torveil
    sys.modules["torveil.tunnelctl"] = FakeTunnelCtl

    # Patch policyctl.enable/disable on the real module.
    from torveil import policyctl
    policyctl.enable = lambda h, p, s: (CALLS.append(("policy_on", (h, p, s))) or 0)
    policyctl.disable = lambda: (CALLS.append(("policy_off", None)) or 0)

    # Let serve() believe it is root.
    helperd.os.geteuid = lambda: 0

    state = Path(os.environ["TORVEIL_STATE_DIR"])
    server = helperd.HelperServer(os.getuid(), state)
    t = threading.Thread(target=server.serve, daemon=True)
    t.start()

    # Wait for the socket + a live ping.
    ok = False
    for _ in range(50):
        if helperd.running(str(state)):
            ok = True
            break
        time.sleep(0.1)
    assert ok, "helper never became reachable"
    print("ping               OK")

    # tunnel_apply
    ok, reply = helperd.call("tunnel_apply", str(state), timeout=5,
                             trans=9040, dns=5399, cgroup="user.slice/x",
                             app_pid=os.getpid(), tor_pid=0)
    assert ok and reply.get("ok"), reply
    print("tunnel_apply       OK ->", reply["message"])
    assert any(c[0] == "apply" for c in CALLS)

    # tunnel_status (real nft query; returns active or not, ok=True either way)
    ok, reply = helperd.call("tunnel_status", str(state), timeout=5)
    assert ok and reply.get("ok") is True, reply
    print("tunnel_status      OK -> active =", reply.get("active"))

    # policy_on / off
    ok, reply = helperd.call("policy_on", str(state), timeout=5,
                             host="127.0.0.1", port=8118, socks=9050)
    assert ok and reply.get("ok"), reply
    print("policy_on          OK")
    ok, reply = helperd.call("policy_off", str(state), timeout=5)
    assert ok and reply.get("ok"), reply
    print("policy_off         OK")

    # unknown command is reported, not fatal
    ok, reply = helperd.call("bogus", str(state), timeout=5)
    assert ok and reply.get("ok") is False, reply
    print("unknown cmd        OK ->", reply.get("error"))

    # tunnel_revert
    ok, reply = helperd.call("tunnel_revert", str(state), timeout=10)
    assert ok and reply.get("ok"), reply
    print("tunnel_revert      OK")

    # shutdown removes the socket
    ok, reply = helperd.call("shutdown", str(state), timeout=5)
    assert ok and reply.get("ok"), reply
    for _ in range(50):
        if not helperd.socket_path(str(state)).exists():
            break
        time.sleep(0.1)
    assert not helperd.socket_path(str(state)).exists(), "socket not removed"
    print("shutdown           OK -> socket removed")

    print("HELPER PROTOCOL TEST PASSED ✔")


if __name__ == "__main__":
    main()
