#!/usr/bin/env bash
# Run the TorVeil core self-test in the background, logging to scratch/.
ROOT="/home/nerdy-prince/.gemini/antigravity/scratch/torveil"
cd "$ROOT"
for p in $(pgrep -f 'tor/bin/tor'); do kill "$p" 2>/dev/null; done
systemctl --user stop torveil-tor.scope 2>/dev/null
rm -f "$HOME/.local/state/torveil/run/tor.pid"
sleep 1
setsid python3 -m torveil.selftest > "$ROOT/scratch/selftest.out" 2>&1 < /dev/null &
echo $! > "$ROOT/scratch/selftest.pid"
echo "selftest pid=$(cat "$ROOT/scratch/selftest.pid")"
