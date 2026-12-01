#!/bin/sh
# Builds the desktop app for every system into $1 (run from provider/, on Linux, by the release workflow).
#   innernet-app-<os>-<arch>[.exe]   the program alone (what installed apps update to)
#   INNERNET-Setup-windows-x64.exe   Windows installer (NSIS), for this user, no admin
#   (the Mac app and disk image: pack/build-mac.sh, on macOS)
#   INNERNET-linux-<arch>.tar.gz     program, icon, menu entry and install-linux.sh
set -eu
OUT="$1"; VERSION="$2"
mkdir -p "$OUT"; W=$(mktemp -d)
LD="-s -w -X main.version=$VERSION -X main.flavor=app"
for target in windows/amd64 windows/arm64 linux/amd64 linux/arm64; do
  os="${target%/*}"; arch="${target#*/}"; ext=""; ld="$LD"
  if [ "$os" = windows ]; then
    ext=".exe"; ld="$LD -H windowsgui"
    [ -n "${NO_ICON:-}" ] || go run github.com/akavel/rsrc@v0.10.2 -arch "$arch" -ico pack/icon.ico -o "rsrc_windows_$arch.syso"
  fi
  CGO_ENABLED=0 GOOS="$os" GOARCH="$arch" go build -trimpath -ldflags "$ld" -o "$W/innernet-app-$os-$arch$ext" .
  rm -f rsrc_windows_*.syso
  cp "$W/innernet-app-$os-$arch$ext" "$OUT/"
done
# Windows installer
cp pack/icon.ico "$W/"
makensis -V2 -DVERSION="$VERSION" -DEXE="$W/innernet-app-windows-amd64.exe" -DOUT="$OUT/INNERNET-Setup-windows-x64.exe" pack/windows.nsi
# macOS: built on a Mac by pack/build-mac.sh (native window, disk image)
# Linux bundles
for arch in amd64 arm64; do
  d="$W/linux-$arch/INNERNET"; mkdir -p "$d"
  cp "$W/innernet-app-linux-$arch" "$d/innernet-app"; cp pack/icon-256.png "$d/icon.png"
  cp pack/innernet.desktop pack/install-linux.sh "$d/"; chmod 755 "$d/innernet-app" "$d/install-linux.sh"
  tar -C "$W/linux-$arch" -czf "$OUT/INNERNET-linux-$arch.tar.gz" INNERNET
done
rm -rf "$W"
ls -la "$OUT"
