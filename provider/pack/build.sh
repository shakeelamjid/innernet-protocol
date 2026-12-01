#!/bin/sh
# Builds the desktop app for every system into $1 (run from provider/, on Linux, by the release workflow).
#   innernet-app-<os>-<arch>[.exe]   the program alone (what installed apps update to)
#   INNERNET-Setup-windows-x64.exe   Windows installer (NSIS), for this user, no admin
#   INNERNET-macOS.zip               the INNERNET.app bundle, Universal (Apple silicon and Intel), macOS 11+,
#                                    ad-hoc signed; signed and notarised when the Apple secrets are set
#   INNERNET-macOS-arm64.zip / -intel.zip   the same file under its old names, for links and older apps
#   INNERNET-linux-<arch>.tar.gz     program, icon, menu entry and install-linux.sh
set -eu
OUT="$1"; VERSION="$2"
mkdir -p "$OUT"; W=$(mktemp -d)
LD="-s -w -X main.version=$VERSION -X main.flavor=app"
for target in windows/amd64 windows/arm64 linux/amd64 linux/arm64 darwin/arm64 darwin/amd64; do
  os="${target%/*}"; arch="${target#*/}"; ext=""; ld="$LD"
  if [ "$os" = windows ]; then
    ext=".exe"; ld="$LD -H windowsgui"
    [ -n "${NO_ICON:-}" ] || go run github.com/akavel/rsrc@v0.10.2 -arch "$arch" -ico pack/icon.ico -o "rsrc_windows_$arch.syso"
  fi
  CGO_ENABLED=0 GOOS="$os" GOARCH="$arch" go build -trimpath -ldflags "$ld" -o "$W/innernet-app-$os-$arch$ext" .
  rm -f rsrc_windows_*.syso
  [ "$os" = darwin ] || cp "$W/innernet-app-$os-$arch$ext" "$OUT/"
done
# Windows installer
cp pack/icon.ico "$W/"
makensis -V2 -DVERSION="$VERSION" -DEXE="$W/innernet-app-windows-amd64.exe" -DOUT="$OUT/INNERNET-Setup-windows-x64.exe" pack/windows.nsi
# macOS: one Universal app (both processors in one program)
go run ./pack/fatmacho "$W/innernet-app-darwin-universal" "$W/innernet-app-darwin-arm64" "$W/innernet-app-darwin-amd64"
cp "$W/innernet-app-darwin-arm64" "$W/innernet-app-darwin-amd64" "$OUT/"   # what installed command-line builds update to
app="$W/mac/INNERNET.app"
mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources"
cp "$W/innernet-app-darwin-universal" "$app/Contents/MacOS/INNERNET"; chmod 755 "$app/Contents/MacOS/INNERNET"
sed "s/__VERSION__/$VERSION/g" pack/Info.plist > "$app/Contents/Info.plist"
cp pack/icon.icns "$app/Contents/Resources/icon.icns"
if [ -n "${APPLE_CERT_P12:-}" ] && command -v rcodesign >/dev/null 2>&1; then
  # Developer ID signing with the hardened runtime, then Apple's notary check (only when the secrets are set)
  printf '%s' "$APPLE_CERT_P12" | base64 -d > "$W/cert.p12"
  rcodesign sign --p12-file "$W/cert.p12" --p12-password "${APPLE_CERT_PASSWORD:-}" --code-signature-flags runtime "$app" >/dev/null
  if [ -n "${APPLE_API_KEY_JSON:-}" ]; then
    printf '%s' "$APPLE_API_KEY_JSON" > "$W/api-key.json"
    rcodesign notary-submit --api-key-file "$W/api-key.json" --staple "$app"
  fi
  rm -f "$W/cert.p12" "$W/api-key.json"
elif command -v rcodesign >/dev/null 2>&1; then
  rcodesign sign "$app" >/dev/null   # ad-hoc: required on Apple silicon
fi
(cd "$W/mac" && zip -qry "$OUT/INNERNET-macOS.zip" INNERNET.app)
cp "$OUT/INNERNET-macOS.zip" "$OUT/INNERNET-macOS-arm64.zip"; cp "$OUT/INNERNET-macOS.zip" "$OUT/INNERNET-macOS-intel.zip"
# Linux bundles
for arch in amd64 arm64; do
  d="$W/linux-$arch/INNERNET"; mkdir -p "$d"
  cp "$W/innernet-app-linux-$arch" "$d/innernet-app"; cp pack/icon-256.png "$d/icon.png"
  cp pack/innernet.desktop pack/install-linux.sh "$d/"; chmod 755 "$d/innernet-app" "$d/install-linux.sh"
  tar -C "$W/linux-$arch" -czf "$OUT/INNERNET-linux-$arch.tar.gz" INNERNET
done
rm -rf "$W"
ls -la "$OUT"
