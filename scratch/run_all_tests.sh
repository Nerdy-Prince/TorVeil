#!/usr/bin/env bash
# Run every TorVeil proof.  Some steps need a real desktop session and will ask
# for administrator rights once (the full-tunnel tests).  Everything else is
# unprivileged.
set -u
ROOT="/home/nerdy-prince/.gemini/antigravity/scratch/torveil"
cd "$ROOT" || exit 1
export PYTHONPATH="$ROOT"
mkdir -p scratch

reset_env() {
    for p in $(pgrep -x tor); do kill "$p" 2>/dev/null; done
    systemctl --user stop torveil-tor.scope 2>/dev/null
    bash scratch/cleanup.sh >/dev/null 2>&1
    sleep 1
}

run() {
    local name="$1"; shift
    echo
    echo "=== $name ==="
    if timeout 400 python3 -u "$@" 2>&1 | tee "scratch/last-$name.out" | tail -4; then
        :
    else
        echo "  (test exited non-zero)"
    fi
    reset_env
}

echo "### Fast, no-root proofs ###"
run safety-guard    scratch/test_tunnel_safety.py
run config-match    scratch/test_config_match.py
run port-reuse      scratch/test_port_reuse.py
run helper-protocol scratch/test_helperd.py
run tunmode         scratch/test_tunmode.py
run cleanip         scratch/test_cleanip.py

echo "### Live Tor proofs (no root) ###"
run selftest        -m torveil.selftest
run proxy-roundtrip -m torveil.roundtrip
run gateway         -m torveil.gatewaytest
run gateway-restart scratch/test_gateway_restart.py
run gateway-portchange scratch/test_gateway_portchange.py
run country-us      scratch/test_country_torgeoip.py US
run country-de      scratch/test_country_torgeoip.py DE

echo "### Root proofs (ask for admin rights) ###"
run supervisor      scratch/test_supervisor.py
run lifecycle       scratch/test_lifecycle.py
run tunnel          -m torveil.tunnelroundtrip
run tun-full-tunnel -m torveil.tuntest

echo
echo "=== DONE — see scratch/last-*.out for details ==="