#!/bin/sh
# INNERNET desktop app for Linux: installs for this user (no root) and opens it.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
bin="$HOME/.local/bin"; apps="$HOME/.local/share/applications"; icons="$HOME/.local/share/icons/hicolor/256x256/apps"
mkdir -p "$bin" "$apps" "$icons"
install -m 755 "$here/innernet-app" "$bin/innernet-app"
install -m 644 "$here/icon.png" "$icons/innernet.png"
sed "s#^Exec=.*#Exec=$bin/innernet-app#" "$here/innernet.desktop" > "$apps/innernet.desktop"
command -v update-desktop-database >/dev/null 2>&1 && update-desktop-database "$apps" >/dev/null 2>&1 || true
echo "Installed. Open INNERNET from your applications menu, or run: $bin/innernet-app"
nohup "$bin/innernet-app" >/dev/null 2>&1 &
