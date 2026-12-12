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
c_info "Done. Launch TorVeil from your app menu, or run: torveil"
echo
echo "  ⚠  Full-tunnel mode rewrites the firewall and needs admin rights."
echo "     Proxy mode works with no special privileges."
