#!/bin/sh
# TorVeil — boot-time firewall recovery.
#
# Runs as root at every boot (installed as torveil-cleanup.service).  If a
# previous session crashed hard (power loss, forced reboot) it may have left
# the `inet torveil` table behind, which would black-hole the whole machine
# before the desktop even starts.  This removes it unconditionally, and never
# touches any other table.
#
# It is safe to run at any time: TorVeil's tunnel is only ever active while the
# app (and its supervised Tor) is running, never across a reboot.
set -eu

TABLE="torveil"
STATE_DIR="${TORVEIL_STATE_DIR:-}"

if command -v nft >/dev/null 2>&1; then
    nft delete table inet "$TABLE" 2>/dev/null || true
fi

# Remove stale state files left by a crashed session, so the next launch does
# not think a tunnel is active.
for dir in "$STATE_DIR" "$HOME/.local/state/torveil" /home/*/.local/state/torveil; do
    [ -n "$dir" ] || continue
    [ -d "$dir" ] || continue
    rm -f "$dir/tunnel_state.json" "$dir/tunnel_supervisor.pid" \
          "$dir/tunnel_stop" 2>/dev/null || true
done

exit 0
