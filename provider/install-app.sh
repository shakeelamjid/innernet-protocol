#!/bin/sh
# Install the INNERNET app on macOS or Linux, for this user.
#   curl -fsSL https://innernetcorp.com/install-app.sh | sh
# It downloads the newest app from innernetcorp.com, checks its SHA-256 against the release's SHA256SUMS,
# installs it and opens it. Files fetched this way are not marked as downloads, so macOS opens the app
# without the "could not be verified" block: this script is the caution instead.
set -eu
DL="${INNERNET_DL:-https://innernetcorp.com/registry/dl/latest}"
say() { printf '%s\n' "$*"; }
die() { printf '  x %s\n' "$*" >&2; exit 1; }
command -v curl >/dev/null 2>&1 || die "this installer needs curl"
if command -v sha256sum >/dev/null 2>&1; then SUM="sha256sum"; elif command -v shasum >/dev/null 2>&1; then SUM="shasum -a 256"; else die "needs sha256sum or shasum"; fi
case "$(uname -s)" in
  Darwin) case "$(uname -m)" in arm64) F=INNERNET-macOS-arm64.zip ;; *) F=INNERNET-macOS-intel.zip ;; esac ;;
  Linux) case "$(uname -m)" in x86_64|amd64) F=INNERNET-linux-amd64.tar.gz ;; aarch64|arm64) F=INNERNET-linux-arm64.tar.gz ;; *) die "no app for $(uname -m)" ;; esac ;;
  *) die "this is for macOS and Linux; on Windows: irm https://innernetcorp.com/install-app.ps1 | iex" ;;
esac
say ""
say "  INNERNET app installer"
say ""
if [ "$(uname -s)" = Darwin ]; then say "  Caution: this app is not from the App Store and is not notarised by Apple."
else say "  Caution: this app is not from your distribution's software store."; fi
say "  It is open source (Apache 2.0) and its download is checked against the published SHA-256."
say "  Press Ctrl+C within 4 seconds if you do not want it."
say ""
sleep 4
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
curl -fsSL "$DL/SHA256SUMS" -o "$T/SHA256SUMS" || die "could not reach the download"
curl -fL --progress-bar "$DL/$F" -o "$T/$F" || die "download failed"
want=$(grep " $F\$" "$T/SHA256SUMS" | cut -d' ' -f1)
got=$(cd "$T" && $SUM "$F" | cut -d' ' -f1)
[ -n "$want" ] && [ "$want" = "$got" ] || die "checksum does not match: not installed"
say "  checksum ok"
if [ "$(uname -s)" = Darwin ]; then
  DEST=/Applications; [ -w "$DEST" ] || { DEST="$HOME/Applications"; mkdir -p "$DEST"; }
  (cd "$T" && unzip -q "$F")
  rm -rf "$DEST/INNERNET.app"; mv "$T/INNERNET.app" "$DEST/"
  xattr -dr com.apple.quarantine "$DEST/INNERNET.app" 2>/dev/null || true
  say "  installed: $DEST/INNERNET.app (find it in Launchpad or Applications)"
  open "$DEST/INNERNET.app"
else
  tar -xzf "$T/$F" -C "$T"
  sh "$T/INNERNET/install-linux.sh"
fi
say ""
