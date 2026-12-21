#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
APP_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
VERSION="1.0.0"
PKG_NAME="kleenix"
ARCH="amd64"
STAGE="$APP_ROOT/dist-linux/${PKG_NAME}_${VERSION}_${ARCH}"
OUT_DEB="$APP_ROOT/dist-linux/${PKG_NAME}_${VERSION}_${ARCH}.deb"

NODE_BIN="$(command -v node || true)"
if [ -z "$NODE_BIN" ]; then
  NODE_BIN="$(ls -1 "$HOME/.nvm/versions/node/"*/bin/node 2>/dev/null | sort -V | tail -n1 || true)"
fi
if [ -z "$NODE_BIN" ] || [ ! -x "$NODE_BIN" ]; then
  echo "Error: Could not find Node.js 22+ binary to bundle." >&2
  exit 1
fi

echo "📦 Bundling standalone Node.js runtime: $NODE_BIN ($("$NODE_BIN" --version))"

rm -rf "$STAGE" "$APP_ROOT/dist-linux/vaultos_${VERSION}_all.deb" "$APP_ROOT/dist-linux/vaultos_${VERSION}_amd64.deb" "$OUT_DEB"
mkdir -p "$STAGE/DEBIAN"
mkdir -p "$STAGE/opt/kleenix/runtime"
mkdir -p "$STAGE/usr/bin"
mkdir -p "$STAGE/usr/share/applications"
mkdir -p "$STAGE/usr/share/icons/hicolor/scalable/apps"

# Copy built application (exclude dev data, git, dist-linux)
cp -r "$APP_ROOT/server" "$STAGE/opt/kleenix/"
cp -r "$APP_ROOT/dist" "$STAGE/opt/kleenix/"
cp -r "$APP_ROOT/desktop" "$STAGE/opt/kleenix/"
cp -r "$APP_ROOT/scripts" "$STAGE/opt/kleenix/"
cp -r "$APP_ROOT/node_modules" "$STAGE/opt/kleenix/"
cp "$APP_ROOT/package.json" "$STAGE/opt/kleenix/"
if [ -f "$APP_ROOT/.env" ]; then
  grep -E '^(SUPABASE_URL|SUPABASE_ANON_KEY)=' "$APP_ROOT/.env" > "$STAGE/opt/kleenix/.env" || true
fi
cp "$NODE_BIN" "$STAGE/opt/kleenix/runtime/node"
chmod 755 "$STAGE/opt/kleenix/runtime/node"
chmod +x "$STAGE/opt/kleenix/desktop/vaultos_app.py"

# Global binary launcher
cat > "$STAGE/usr/bin/kleenix" <<'EOF'
#!/usr/bin/env bash
export VAULTOS_DATA_DIR="${VAULTOS_DATA_DIR:-$HOME/.local/share/kleenix/data}"
mkdir -p "$VAULTOS_DATA_DIR"
exec python3 /opt/kleenix/desktop/vaultos_app.py "$@"
EOF
chmod 755 "$STAGE/usr/bin/kleenix"

# Icon & Desktop Entry
cp "$APP_ROOT/desktop/vaultos.svg" "$STAGE/usr/share/icons/hicolor/scalable/apps/kleenix.svg"
cat > "$STAGE/usr/share/applications/kleenix.desktop" <<'EOF'
[Desktop Entry]
Name=Kleenix
GenericName=Linux Storage Analyzer, Cleaner & Hardware Monitor
Comment=Full-system disk analyzer, safe Junk Cleaner, AI Model Hub, Project Graveyard, and live RAM/GPU/CPU monitor
Exec=/usr/bin/kleenix
Icon=kleenix
Terminal=false
Type=Application
Categories=System;Utility;FileTools;Monitor;
StartupWMClass=Kleenix
StartupNotify=true
EOF

# Debian control metadata (zero external Node.js needed!)
cat > "$STAGE/DEBIAN/control" <<EOF
Package: kleenix
Version: ${VERSION}
Section: utils
Priority: optional
Architecture: ${ARCH}
Depends: python3, python3-gi, gir1.2-gtk-3.0, gir1.2-webkit2-4.1
Maintainer: Kleenix <support@kleenix.local>
Description: Kleenix — Standalone Linux Storage Analyzer, Cleaner & Hardware Monitor
 Self-contained desktop application with bundled Node.js 22 runtime.
 Includes full-system disk scanner, safe Junk Cleaner, AI Model Hub with live
 GPU VRAM fit checker, Project Graveyard cleaner, Storage Time Machine,
 real-time RAM/GPU/CPU monitor with End Task & Boost Mode, and no login required.
EOF

dpkg-deb -Zxz --build --root-owner-group "$STAGE" "$OUT_DEB"
rm -rf "$STAGE"

ls -lh "$OUT_DEB"
echo "✅ Built standalone .deb installer (Node.js bundled): $OUT_DEB"
