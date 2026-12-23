#!/usr/bin/env bash

set -euo pipefail
umask 022

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

PACKAGE="linux-xiv-authenticator"
ARCH="$(dpkg --print-architecture)"
VERSION="$(python3 "$ROOT/packaging/package-version.py" deb)"

MAINTAINER="JoeSparkx Software <90148778+JoeSparkx@users.noreply.github.com>"

dpkg --validate-version "$VERSION"

WORK="$(mktemp -d)"
trap 'rm -rf -- "$WORK"' EXIT

PKG="$WORK/debian/$PACKAGE"

mkdir -p "$PKG" "$WORK/debian"

"$ROOT/packaging/stage-desktop.sh" "$PKG"

cat > "$WORK/debian/control" <<CONTROL
Source: $PACKAGE
Section: utils
Priority: optional
Maintainer: $MAINTAINER

Package: $PACKAGE
Architecture: any
Description: Desktop XIV authenticator
CONTROL

SHLIBS="$(
    cd "$WORK"

    dpkg-shlibdeps -O \
        -e"$PKG/usr/bin/xiv-auth-gui" \
        -e"$PKG/usr/bin/xiv-auth" |
        sed -n 's/^shlibs:Depends=//p'
)"

[[ -n "$SHLIBS" ]]

SIZE="$(du -sk "$PKG" | cut -f1)"

mkdir -p "$PKG/DEBIAN"

cat > "$PKG/DEBIAN/control" <<CONTROL
Package: $PACKAGE
Version: $VERSION
Section: utils
Priority: optional
Architecture: $ARCH
Maintainer: $MAINTAINER
Installed-Size: $SIZE
Depends: $SHLIBS, libtss2-tcti-device0t64, libwayland-client0, libxkbcommon0, fontconfig, xdg-utils
Recommends: xdg-desktop-portal
Homepage: https://joesparkx-software.github.io/
Description: Desktop OTP authenticator for Final Fantasy XIV
 Linux XIV Authenticator generates one-time passwords using
 a locally encrypted vault with optional TPM 2.0 protection.
 .
 Includes a graphical application, command-line interface,
 QR code import and XIVLauncher integration.
CONTROL

find "$PKG" -type d -exec chmod 0755 {} +

mkdir -p "$ROOT/dist"

OUTPUT="$ROOT/dist/${PACKAGE}_${VERSION}_${ARCH}.deb"

dpkg-deb --root-owner-group --build "$PKG" "$OUTPUT"

echo "Package created: $OUTPUT"
