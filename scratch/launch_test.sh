#!/usr/bin/env bash
# Launch TorVeil for testing, capturing everything.
ROOT="/home/nerdy-prince/.gemini/antigravity/scratch/torveil"
cd "$ROOT" || exit 1
export DISPLAY=:0.0
export PYTHONPATH="$ROOT"
export DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$(id -u)/bus"
pkill -f 'python3 -m torveil' 2>/dev/null
sleep 1
exec python3 -m torveil
