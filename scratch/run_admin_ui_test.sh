#!/usr/bin/env bash
# Run the headless GTK admin-rights test under an isolated Xvfb.
set -u
cd "$(dirname "$0")/.." || exit 1
pkill -f 'Xvfb :77' 2>/dev/null
sleep 1
XVFB_PID=""
Xvfb :77 -screen 0 1280x900x24 >/tmp/xvfb77.log 2>&1 &
XVFB_PID=$!
sleep 2
DISPLAY=:77 GDK_BACKEND=x11 GSETTINGS_BACKEND=memory PYTHONPATH=. \
  timeout 45 python3 -u scratch/test_admin_ui.py
RC=$?
kill "$XVFB_PID" 2>/dev/null
exit $RC
