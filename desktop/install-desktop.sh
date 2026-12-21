#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
APP_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

chmod +x "$SCRIPT_DIR/vaultos_app.py"

mkdir -p "$HOME/.local/bin" "$HOME/.local/share/applications" "$HOME/.local/share/icons/hicolor/scalable/apps"

cp "$SCRIPT_DIR/vaultos.svg" "$HOME/.local/share/icons/hicolor/scalable/apps/vaultos.svg"

cat > "$HOME/.local/bin/vaultos" <<EOF
#!/usr/bin/env bash
exec python3 "$SCRIPT_DIR/vaultos_app.py" "\$@"
EOF
chmod +x "$HOME/.local/bin/vaultos"

cat > "$HOME/.local/share/applications/vaultos.desktop" <<EOF
[Desktop Entry]
Name=Kleenix
GenericName=Linux File Storage & Hardware Monitor
Comment=Encrypted Linux file storage, full disk analyzer, and live RAM/GPU/CPU telemetry
Exec=$HOME/.local/bin/vaultos
Icon=$HOME/.local/share/icons/hicolor/scalable/apps/vaultos.svg
Terminal=false
Type=Application
Categories=System;Utility;FileTools;Monitor;
Keywords=storage;files;disk;ram;gpu;monitor;vault;encryption;
StartupWMClass=Kleenix
StartupNotify=true
EOF

if command -v update-desktop-database >/dev/null 2>&1; then
  update-desktop-database "$HOME/.local/share/applications" >/dev/null 2>&1 || true
fi

echo "✅ Kleenix Desktop App installed!"
echo "   • Command : vaultos ($HOME/.local/bin/vaultos)"
echo "   • Launcher: $HOME/.local/share/applications/vaultos.desktop"
echo "   • Icon    : $HOME/.local/share/icons/hicolor/scalable/apps/vaultos.svg"
