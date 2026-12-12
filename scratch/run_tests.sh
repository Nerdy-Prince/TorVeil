#!/usr/bin/env bash
# Run every TorVeil proof. Needs a real desktop session for the browser steps.
ROOT="/home/nerdy-prince/.gemini/antigravity/scratch/torveil"
cd "$ROOT" || exit 1
export PYTHONPATH="$ROOT"
mkdir -p scratch
for p in $(pgrep -x tor); do kill "$p"; done
systemctl --user stop torveil-tor.scope 2>/dev/null
sleep 1

echo "=== 1/5 core self-test (ports + verification, no root) ==="
python3 -u -m torveil.selftest                     | tee scratch/1-selftest.out

echo "=== 2/5 proxy mode (gsettings + xfconf + browser policy) ==="
python3 -u -m torveil.roundtrip                    | tee scratch/2-roundtrip.out

echo "=== 3/5 proxy mode with real browsers ==="
python3 -u -m torveil.proxytest                    | tee scratch/3-proxy.out

echo "=== 4/5 gateway mode (share Tor on chosen ports) ==="
python3 -u -m torveil.gatewaytest                  | tee scratch/4-gateway.out

echo "=== 5/5 full tunnel (asks for admin rights via pkexec) ==="
python3 -u -m torveil.tunnelroundtrip              | tee scratch/5-tunnel.out

echo "=== cleanup ==="
bash scratch/cleanup.sh
