#!/bin/sh
# Builds the Mac app on macOS (the release workflow's Mac job) into $1:
#   INNERNET-macOS.dmg                    the disk image people download: INNERNET and a link to Applications
#   INNERNET-macOS.zip (+ -arm64/-intel)  the same app zipped, what installed apps update to
#   innernet-app-darwin-arm64 / -amd64    the program alone
# The app is Universal (Apple silicon and Intel), macOS 11.3 or later: a native window (pack/mac/INNERNET.swift,
# WKWebView) around the INNERNET program. Ad-hoc signed; with the Apple secrets set it is signed with a Developer
# ID (hardened runtime) and notarised, and opens with no warning.
set -eu
OUT="$1"; VERSION="$2"
mkdir -p "$OUT"; W=$(mktemp -d)
LD="-s -w -X main.version=$VERSION -X main.flavor=app"
for arch in arm64 amd64; do
  CGO_ENABLED=0 GOOS=darwin GOARCH="$arch" go build -trimpath -ldflags "$LD" -o "$W/innernet-app-darwin-$arch" .
  cp "$W/innernet-app-darwin-$arch" "$OUT/"
done
lipo -create -output "$W/innernet-app" "$W/innernet-app-darwin-arm64" "$W/innernet-app-darwin-amd64"
for t in arm64 x86_64; do
  swiftc -O -target "$t-apple-macos11.3" -framework Cocoa -framework WebKit pack/mac/INNERNET.swift -o "$W/shell-$t"
done
lipo -create -output "$W/INNERNET" "$W/shell-arm64" "$W/shell-x86_64"

app="$W/root/INNERNET.app"
mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources"
cp "$W/INNERNET" "$app/Contents/MacOS/INNERNET"
cp "$W/innernet-app" "$app/Contents/MacOS/innernet-app"
chmod 755 "$app/Contents/MacOS/INNERNET" "$app/Contents/MacOS/innernet-app"
sed "s/__VERSION__/$VERSION/g" pack/Info.plist > "$app/Contents/Info.plist"
cp pack/icon.icns "$app/Contents/Resources/icon.icns"

ID="-"   # ad-hoc
if [ -n "${APPLE_CERT_P12:-}" ]; then
  KC="$W/build.keychain"; KP=$(uuidgen)
  security create-keychain -p "$KP" "$KC"; security set-keychain-settings "$KC"; security unlock-keychain -p "$KP" "$KC"
  printf '%s' "$APPLE_CERT_P12" | base64 -D > "$W/cert.p12"
  security import "$W/cert.p12" -k "$KC" -P "${APPLE_CERT_PASSWORD:-}" -T /usr/bin/codesign >/dev/null
  security set-key-partition-list -S apple-tool:,apple: -s -k "$KP" "$KC" >/dev/null
  security list-keychains -d user -s "$KC" $(security list-keychains -d user | tr -d '"')
  ID=$(security find-identity -v -p codesigning "$KC" | awk -F'"' '/Developer ID Application/ {print $2; exit}')
  rm -f "$W/cert.p12"
fi
if [ "$ID" = "-" ]; then
  codesign --force --sign - "$app/Contents/MacOS/innernet-app"
  codesign --force --sign - "$app"
else
  codesign --force --options runtime --timestamp --sign "$ID" "$app/Contents/MacOS/innernet-app"
  codesign --force --options runtime --timestamp --sign "$ID" "$app"
fi
codesign --verify --strict "$app"

ln -s /Applications "$W/root/Applications"
hdiutil create -volname INNERNET -srcfolder "$W/root" -ov -format UDZO "$OUT/INNERNET-macOS.dmg" >/dev/null
if [ "$ID" != "-" ]; then
  codesign --force --timestamp --sign "$ID" "$OUT/INNERNET-macOS.dmg"
  if [ -n "${APPLE_API_KEY_P8:-}" ]; then
    printf '%s' "$APPLE_API_KEY_P8" > "$W/key.p8"
    xcrun notarytool submit "$OUT/INNERNET-macOS.dmg" --key "$W/key.p8" --key-id "$APPLE_API_KEY_ID" --issuer "$APPLE_API_ISSUER" --wait
    xcrun stapler staple "$OUT/INNERNET-macOS.dmg"
    xcrun stapler staple "$app" || true
    rm -f "$W/key.p8"
  fi
fi
(cd "$W/root" && ditto -c -k --keepParent INNERNET.app "$OUT/INNERNET-macOS.zip")
cp "$OUT/INNERNET-macOS.zip" "$OUT/INNERNET-macOS-arm64.zip"; cp "$OUT/INNERNET-macOS.zip" "$OUT/INNERNET-macOS-intel.zip"
rm -rf "$W"
ls -la "$OUT"
