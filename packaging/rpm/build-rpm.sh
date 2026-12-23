#!/usr/bin/env bash

set -euo pipefail
umask 022

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

PACKAGE="linux-xiv-authenticator"

VERSION="$(python3 "$ROOT/packaging/package-version.py" rpm-version)"
RELEASE="$(python3 "$ROOT/packaging/package-version.py" rpm-release)"

WORK="$(mktemp -d)"
trap 'rm -rf -- "$WORK"' EXIT

mkdir -p "$WORK"/{BUILD,BUILDROOT,RPMS,SOURCES,SPECS,SRPMS,stage}

"$ROOT/packaging/stage-desktop.sh" "$WORK/stage"

cat > "$WORK/SPECS/$PACKAGE.spec" <<SPEC
%global debug_package %{nil}

Name: $PACKAGE
Version: $VERSION
Release: $RELEASE%{?dist}
Summary: Desktop OTP authenticator for Final Fantasy XIV
License: AGPL-3.0-or-later
URL: https://joesparkx-software.github.io/

Requires: tpm2-tss
Requires: fontconfig
Requires: libwayland-client
Requires: libxkbcommon
Requires: xdg-utils
Recommends: xdg-desktop-portal

%description
Linux XIV Authenticator provides encrypted local OTP storage,
optional TPM 2.0 protection, QR import and XIVLauncher integration.

Includes a graphical interface and command-line application.

%install
mkdir -p "%{buildroot}"
cp -a "$WORK/stage/." "%{buildroot}/"

%files
/usr/bin/xiv-auth
/usr/bin/xiv-auth-gui
/usr/share/applications/io.github.JoeSparkx_Software.LinuxXIVAuthenticator.desktop
/usr/share/icons/hicolor/*/apps/io.github.JoeSparkx_Software.LinuxXIVAuthenticator.png
%license /usr/share/doc/linux-xiv-authenticator/LICENSE
%license /usr/share/doc/linux-xiv-authenticator/copyright
SPEC

rpmbuild -bb \
    --define "_topdir $WORK" \
    "$WORK/SPECS/$PACKAGE.spec"

mkdir -p "$ROOT/dist"

find "$WORK/RPMS" -type f -name '*.rpm' \
    -exec cp -t "$ROOT/dist" {} +

echo "RPM packaging completed."
