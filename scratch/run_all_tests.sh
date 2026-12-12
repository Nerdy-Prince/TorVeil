#!/usr/bin/env bash
# Run the non-root proofs back to back and print a compact result.
set -u
ROOT="/home/nerdy-prince/.gemini/antigravity/scratch/torveil"
cd "$ROOT" || exit 1
export PYTHONPATH="$ROOT"
for p in $(pgrep -x tor); do kill "$p" 2>/dev/null; done
bash scratch/cleanup.sh >/dev/null 2>&1
sleep 1

run() {
    local name="$1"; shift
    echo "=== $name ==="
    if timeout 320 python3 -u "$@" >"/tmp/t_$name.log" 2>&1; then
        tail -3 "/tmp/t_$name.log"
    else
        echo "FAILED (rc=$?)"
        tail -6 "/tmp/t_$name.log"
    fi
    bash scratch/cleanup.sh >/dev/null 2>&1
    sleep 2
}

run proxy_roundtrip -m torveil.roundtrip
run gateway        -m torveil.gatewaytest
run gw_restart     scratch/test_gateway_restart.py
run port_reuse     scratch/test_port_reuse.py
run country_us     scratch/test_country_torgeoip.py US
run country_de     scratch/test_country_torgeoip.py DE
run supervisor     scratch/test_supervisor.py
run lifecycle      scratch/test_lifecycle.py
echo "=== ALL DONE ==="
