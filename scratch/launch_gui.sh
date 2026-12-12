#!/usr/bin/env bash
# Launch TorVeil with auto-connect for screenshot testing.
ROOT="/home/nerdy-prince/.gemini/antigravity/scratch/torveil"
cd "$ROOT"
export DISPLAY=:0.0
export TORVEIL_AUTOCONNECT=1
pkill -f 'python3 -m torveil' 2>/dev/null
sleep 1
setsid python3 -m torveil > "$ROOT/.cache/gui.log" 2>&1 < /dev/null &
echo $! > "$ROOT/.cache/gui.pid"
echo "launched pid=$(cat "$ROOT/.cache/gui.pid")"
