#!/usr/bin/env bash
# =============================================================================
# TorVeil installer — sets up the userspace Tor binary and a desktop entry.
# Made with ♥ by Nerdy Prince — github.com/Nerdy-Prince
# =============================================================================
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VENDOR="$ROOT/vendor/tor"
CACHE="$ROOT/.cache"

c_info() { printf "\033[1;35m==>\033[0m %s\n" "$1"; }
c_ok()   { printf "\033[1;32m  ✔\033[0m %s\n" "$1"; }
c_warn() { printf "\033[1;33m  !\033[0m %s\n" "$1"; }
c_err()  { printf "\033[1;31m  ✘\033[0m %s\n" "$1" >&2; }

mkdir -p "$VENDOR/bin" "$VENDOR/lib" "$CACHE"

# -----------------------------------------------------------------------------
# 1) Obtain a Tor binary (userspace, no root).
# -----------------------------------------------------------------------------
if [ -x "$VENDOR/bin/tor" ]; then
    c_ok "Tor binary already present: $VENDOR/bin/tor"
elif command -v tor >/dev/null 2>&1; then
    c_ok "Using system Tor: $(command -v tor)"
else
    c_info "Downloading a userspace Tor (no root needed)…"
    # Prefer the distro package via apt-get download (fast, dependency-light).
    if command -v apt-get >/dev/null 2>&1; then
        ( cd "$CACHE" && apt-get download tor 2>/dev/null ) || true
        DEB="$(ls -t "$CACHE"/tor_*.deb 2>/dev/null | head -1 || true)"
        if [ -n "$DEB" ]; then
            TMP="$(mktemp -d)"
            dpkg-deb -x "$DEB" "$TMP"
            cp "$TMP/usr/bin/tor" "$VENDOR/bin/tor"
            chmod +x "$VENDOR/bin/tor"
            # grab any missing shared libs the binary needs
            for lib in "$TMP"/usr/lib/*/lib*.so*; do
                [ -e "$lib" ] && cp -a "$lib" "$VENDOR/lib/" 2>/dev/null || true
            done
            rm -rf "$TMP"
            c_ok "Installed Tor from distro package."
        fi
    fi
fi

# Fallback: Tor Expert Bundle (tor + pluggable transports).
if [ ! -x "$VENDOR/bin/tor" ]; then
    c_info "Trying the Tor Expert Bundle…"
    URL="https://dist.torproject.org/torbrowser/16.0.4/tor-expert-bundle-linux-x86_64-16.0.4.tar.gz"
    if curl -sSL -C - --retry 10 --retry-all-errors -m 900 -o "$CACHE/tor.tar.gz" "$URL"; then
        TMP="$(mktemp -d)"
        tar xzf "$CACHE/tor.tar.gz" -C "$TMP" 2>/dev/null || true
        FOUND="$(find "$TMP" -type f -name tor | head -1 || true)"
        if [ -n "$FOUND" ]; then
            cp "$FOUND" "$VENDOR/bin/tor"; chmod +x "$VENDOR/bin/tor"
            cp -a "$(dirname "$FOUND")"/* "$VENDOR/bin/" 2>/dev/null || true
            c_ok "Installed Tor from the Expert Bundle."
        fi
        rm -rf "$TMP"
    fi
fi

if [ ! -x "$VENDOR/bin/tor" ] && ! command -v tor >/dev/null 2>&1; then
    c_err "Could not obtain a Tor binary. Install it manually:"
    c_err "  sudo apt install tor     (or place a bundle under vendor/tor)"
    exit 1
fi

# Fix the shared-library path for the bundled binary.
if [ -x "$VENDOR/bin/tor" ] && ls "$VENDOR/lib"/*.so* >/dev/null 2>&1; then
    if LD_LIBRARY_PATH="$VENDOR/lib" "$VENDOR/bin/tor" --version >/dev/null 2>&1; then
        c_ok "Bundled Tor runs with bundled libraries."
    else
        c_warn "Bundled Tor needs extra libs; will fall back to system tor if present."
    fi
fi

# -----------------------------------------------------------------------------
# 2b) Full-tunnel engine: vendored sing-box (TUN + userspace netstack).
# -----------------------------------------------------------------------------
# Arman VPN drives a TUN device through SagerNet's sing-tun/gvisor netstack.
# TorVeil ships the same engine (sing-box) so Full-tunnel mode captures every
# process by policy routing with fake-IP DNS, instead of only redirecting TCP.
SINGBOX="$ROOT/vendor/sing-box/sing-box"
if [ ! -x "$SINGBOX" ] && ! command -v sing-box >/dev/null 2>&1; then
    c_info "Fetching sing-box (Full-tunnel engine, ~33 MB download)…"
    SB_VER="1.14.9"
    SB_URL="https://github.com/SagerNet/sing-box/releases/download/v${SB_VER}/sing-box-${SB_VER}-linux-amd64-glibc.tar.gz"
    TMP="$(mktemp -d)"
    if command -v curl >/dev/null 2>&1 \
       && curl -fsSL --max-time 180 -o "$TMP/sb.tgz" "$SB_URL"; then
        tar -xzf "$TMP/sb.tgz" -C "$TMP" 2>/dev/null
        SRC_BIN="$(find "$TMP" -type f -name sing-box | head -1)"
        if [ -n "$SRC_BIN" ]; then
            mkdir -p "$ROOT/vendor/sing-box"
            cp "$SRC_BIN" "$SINGBOX" && chmod +x "$SINGBOX"
            sha256sum "$SINGBOX" > "$ROOT/vendor/sing-box/SHA256SUMS"
        fi
    fi
    rm -rf "$TMP"
fi

if [ -x "$SINGBOX" ]; then
    c_ok "sing-box present ($("$SINGBOX" version 2>/dev/null | head -1))."
elif command -v sing-box >/dev/null 2>&1; then
    c_ok "system sing-box found; Full-tunnel will use it."
else
    c_warn "sing-box not found — Full-tunnel will use the firewall fallback."
    c_warn "  (install it, or restore vendor/sing-box/sing-box, to get the"
    c_warn "   strong TUN tunnel that matches Arman VPN.)"
fi

# -----------------------------------------------------------------------------
# 2c) Clean-IP egress: vendored aether (Cloudflare WARP client).
# -----------------------------------------------------------------------------
# A Cloudflare WARP exit is a far cleaner IP than Tor (it passes Google; the
# VPN's own Fastly exit scores 100/100 on fraud, WARP scores ~9).  It runs on
# TorVeil's own port and never touches system routing.  We fetch the matching
# upstream release when possible, and also reuse a copy already on the machine
# (e.g. bundled with Arman VPN).
AETHER="$ROOT/vendor/aether/aether"
AETHER_VER="2.5.0"
if [ ! -x "$AETHER" ]; then
    c_info "Fetching aether (Clean-IP WARP client, ~25 MB)…"
    TMP="$(mktemp -d)"
    A_URL="https://github.com/CluvexStudio/Aether/releases/download/v${AETHER_VER}/aether-linux-x86_64.tar.gz"
    if command -v curl >/dev/null 2>&1 \
       && curl -fsSL --max-time 300 -o "$TMP/aether.tgz" "$A_URL"; then
        tar -xzf "$TMP/aether.tgz" -C "$TMP" 2>/dev/null
        SRC_BIN="$(find "$TMP" -type f -name aether | head -1)"
        if [ -n "$SRC_BIN" ]; then
            mkdir -p "$ROOT/vendor/aether"
            cp "$SRC_BIN" "$AETHER" && chmod +x "$AETHER"
            sha256sum "$AETHER" > "$ROOT/vendor/aether/SHA256SUMS"
            # The release also ships pluggable transports; keep them alongside.
            SRC_PT="$(find "$TMP" -type d -name pt | head -1)"
            [ -n "$SRC_PT" ] && cp -r "$SRC_PT" "$ROOT/vendor/aether/" 2>/dev/null
        fi
    fi
    rm -rf "$TMP"
fi
if [ ! -x "$AETHER" ]; then
    for cand in "$HOME/Public/apps/arman-vpn/core/aether" \
                "/opt/arman-vpn/core/aether"; do
        [ -x "$cand" ] && AETHER="$cand" && break
    done
fi
if [ -x "$AETHER" ]; then
    c_ok "Clean-IP WARP client present ($("$AETHER" --version 2>/dev/null | head -1))."
else
    c_warn "aether (Cloudflare WARP client) not found — the Clean IP egress"
    c_warn "  will be disabled. Put a copy at vendor/aether/aether to enable it."
fi

# -----------------------------------------------------------------------------
# 2) Python GUI dependencies check.
# -----------------------------------------------------------------------------
c_info "Checking GUI toolkit (GTK4 + libadwaita)…"
if python3 - <<'PY' 2>/dev/null
import gi
gi.require_version("Gtk", "4.0"); gi.require_version("Adw", "1")
from gi.repository import Gtk, Adw
PY
then
    c_ok "GTK4 + libadwaita available."
else
    c_warn "Missing GTK4/libadwaita. Install with:"
    c_warn "  sudo apt install python3-gi gir1.2-gtk-4.0 gir1.2-adw-1"
fi

# -----------------------------------------------------------------------------
# 3) Desktop entry + icons + launcher.
# -----------------------------------------------------------------------------
c_info "Installing desktop entry and icons…"
APPS="$HOME/.local/share/applications"
BIN="$HOME/.local/bin"
ICONS="$HOME/.local/share/icons/hicolor"
mkdir -p "$APPS" "$BIN"
for sz in 48 64 128 256 512; do
    mkdir -p "$ICONS/${sz}x${sz}/apps"
    if [ -f "$ROOT/torveil/assets/icons/torveil_${sz}.png" ]; then
        cp "$ROOT/torveil/assets/icons/torveil_${sz}.png" \
           "$ICONS/${sz}x${sz}/apps/torveil.png"
    fi
done
gtk-update-icon-cache -f -t "$ICONS" >/dev/null 2>&1 || true

cat > "$BIN/torveil" <<EOF
#!/usr/bin/env bash
# TorVeil launcher, generated by install.sh.
# It also guarantees a graphical polkit agent, because without one the
# password dialog never appears (pkexec falls back to an invisible text
# prompt).  This is a per-session, unprivileged helper.
export LD_LIBRARY_PATH="$VENDOR/lib:\${LD_LIBRARY_PATH:-}"
export PYTHONPATH="$ROOT:\${PYTHONPATH:-}"
exec python3 -m torveil "\$@"
EOF
chmod +x "$BIN/torveil"

cat > "$APPS/torveil.desktop" <<EOF
[Desktop Entry]
Type=Application
Name=TorVeil
GenericName=Tor Proxy & Tunnel
Comment=Route your whole system through the Tor network
Exec=$BIN/torveil
Icon=torveil
Terminal=false
Categories=Network;Security;System;
Keywords=tor;proxy;privacy;anonymity;vpn;tunnel;
StartupWMClass=TorVeil
EOF

c_ok "Launcher: $BIN/torveil"
c_ok "Menu entry: $APPS/torveil.desktop"

# -----------------------------------------------------------------------------
# 4) polkit: make sure a graphical password dialog can actually appear.
# -----------------------------------------------------------------------------
# Many minimal desktops (Xubuntu included) ship a polkit agent but never start
# it, and then `pkexec` silently falls back to a text prompt nobody can see —
# which looks exactly like "the app never asks for a password".
POLICY_DST="/usr/share/polkit-1/actions/io.github.NerdyPrince.TorVeil.policy"
if [ -f "$ROOT/torveil/assets/io.github.NerdyPrince.TorVeil.policy" ] \
   && [ ! -f "$POLICY_DST" ]; then
    c_info "Installing the polkit action (one password prompt)…"
    if pkexec install -m 644 \
        "$ROOT/torveil/assets/io.github.NerdyPrince.TorVeil.policy" \
        "$POLICY_DST" 2>/dev/null; then
        c_ok "polkit action installed (dialog now explains what it is for)."
    else
        c_warn "polkit action not installed — the dialog will use its default text."
    fi
fi

if python3 - <<'PY'
import sys
sys.path.insert(0, "$ROOT".replace("\\", "/"))
from torveil import polkit
ok, msg = polkit.ensure_agent()
print(msg)
sys.exit(0 if ok else 1)
PY
then
    c_ok "A graphical polkit agent is available for the password dialog."
else
    c_warn "No polkit agent found. Install one to get a password dialog:"
    c_warn "  sudo apt install mate-polkit"
fi

# -----------------------------------------------------------------------------
# 4b) optional: GeoIP database, needed only for exit-country selection.
# -----------------------------------------------------------------------------
if python3 - <<'PY'
import sys
sys.path.insert(0, "$ROOT".replace("\\", "/"))
from torveil import geoip
sys.exit(0 if geoip.find_geoip() else 1)
PY
then
    c_ok "A GeoIP database was found — you can pick an exit country."
else
    c_warn "No GeoIP database found. Exit-country selection needs one:"
    c_warn "  sudo apt install tor-geoipdb    (or keep Tor Browser installed)"
    c_warn "Everything else works without it."
fi

# -----------------------------------------------------------------------------
# 5) boot recovery: never let a crashed session black-hole the next boot.
# -----------------------------------------------------------------------------
# If the machine loses power while the tunnel is up, the `inet torveil` table
# would survive into the next boot and block all networking.  This oneshot unit
# removes it (and any stale state file) before the network comes up.
BOOT_UNIT_SRC="$ROOT/scratch/torveil-boot-cleanup.sh"
BOOT_UNIT_DST="/usr/local/libexec/torveil-boot-cleanup"
BOOT_SERVICE="/etc/systemd/system/torveil-cleanup.service"
if [ -f "$BOOT_UNIT_SRC" ] && [ ! -f "$BOOT_SERVICE" ]; then
    c_info "Installing boot-time firewall recovery (one password prompt)…"
    if pkexec install -m 755 "$BOOT_UNIT_SRC" "$BOOT_UNIT_DST" 2>/dev/null \
       && pkexec tee "$BOOT_SERVICE" >/dev/null <<'UNIT'
[Unit]
Description=TorVeil — remove a leftover Tor tunnel firewall table
DefaultDependencies=no
After=local-fs.target
Before=network-pre.target shutdown.target

[Service]
Type=oneshot
ExecStart=/usr/local/libexec/torveil-boot-cleanup
RemainAfterExit=no

[Install]
WantedBy=multi-user.target
UNIT
    then
        pkexec systemctl daemon-reload 2>/dev/null || true
        pkexec systemctl enable torveil-cleanup.service 2>/dev/null || true
        c_ok "Boot recovery enabled (a crash can never black-hole the next boot)."
    else
        c_warn "Boot recovery not installed — a power loss mid-tunnel could"
        c_warn "leave the firewall table behind. Remove it manually with:"
        c_warn "  sudo nft delete table inet torveil"
    fi
fi

c_info "Done. Launch TorVeil from your app menu, or run: torveil"
echo
echo "  TorVeil asks for administrator rights when it opens, so the tunnel"
echo "  and the browser policy are ready to go. Proxy-only use needs no root."
