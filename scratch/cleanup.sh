#!/usr/bin/env bash
# Clean up all TorVeil processes and revert the system proxy + tunnel.
# Never blocks on a password prompt: the root-only parts are time-limited and
# skipped if nobody answers.
ROOT="/home/nerdy-prince/.gemini/antigravity/scratch/torveil"
cd "$ROOT" || exit 1
export PYTHONPATH="$ROOT"

for p in $(pgrep -f 'python3 -m torveil'); do kill "$p" 2>/dev/null; done
for p in $(pgrep -x tor); do kill "$p" 2>/dev/null; done
systemctl --user stop torveil-tor.scope 2>/dev/null
sleep 2

# Non-root proxy bits (always safe and instant).
DISPLAY=:0.0 timeout 30 python3 -c "
import sys; sys.path.insert(0, '$ROOT')
from torveil.proxy_manager import ProxyManager
print('revert:', ProxyManager().revert(browser_policy=False))
" 2>&1 | tail -1

# The policy file needs root; 30 s is plenty for a cached credential and short
# enough that this script can never appear to hang.
if ls /etc/opt/chrome/policies/managed/torveil-proxy.json >/dev/null 2>&1 \
   || grep -qs '"Proxy"' /etc/firefox/policies/policies.json \
   || grep -qs '"Proxy"' /var/snap/firefox/current/distribution/policies.json
then
  timeout 40 pkexec python3 -c "
import sys; sys.path.insert(0, '$ROOT')
from torveil.policyctl import main
sys.exit(main(['off']))
" >/dev/null 2>&1 || echo "  (browser policy cleanup skipped — needs admin)"
fi

# Firewall: disabling a tunnel normally removes the table already, so this is
# only a safety net. Never raise a password prompt unless asked explicitly —
# a silent prompt is what made this script look "hung".
STATE="$HOME/.local/state/torveil/tunnel_state.json"
if [ "$1" = "--force-root" ]; then
  timeout 40 pkexec nft delete table inet torveil 2>/dev/null \
    && echo "  firewall table removed"
  rm -f "$STATE"
elif [ -f "$STATE" ]; then
  echo "  tunnel state file found — run this to clear it:"
  echo "    sudo nft delete table inet torveil && rm -f $STATE"
fi

echo "--- state ---"
echo "proxy mode: $(gsettings get org.gnome.system.proxy mode 2>/dev/null)"
echo "xfce proxy: $(xfconf-query -c xfce4-session -p /startup/proxy/use 2>/dev/null)"
ls "$HOME/.config/environment.d/torveil.conf" >/dev/null 2>&1 \
  && echo "env.d REMAINS" || echo "env.d clean"
echo "tor procs: $(pgrep -x tor | tr '\n' ' ')"
echo "app procs: $(pgrep -f 'python3 -m torveil' | tr '\n' ' ')"
if nft list tables 2>/dev/null | grep -q torveil; then
  echo "firewall REMAINS (needs admin: sudo nft delete table inet torveil)"
else
  echo "firewall clean"
fi