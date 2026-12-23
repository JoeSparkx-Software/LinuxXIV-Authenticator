#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later

set -euo pipefail
umask 077
export LC_ALL=C

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PRIMARY="5F24C34BD29333E7D2CDAE2661A353979B9853F9"
KEY="$ROOT/packaging/keys/RPM-GPG-KEY-LinuxXIVAuthenticator.asc"

fail() {
    echo "Error: $*" >&2
    exit 1
}

[[ ${GITHUB_EVENT_NAME:-} == workflow_dispatch &&
   ${GITHUB_REF:-} == refs/heads/release/* ]] ||
    fail "Manual release branch required"

[[ $# -eq 2 ]] || fail "Expected Debian and RPM artifact directories"

VERSION="$(python3 "$ROOT/packaging/package-version.py" semver)"

[[ "${GITHUB_REF#refs/heads/release/}" == "$VERSION" ]] ||
    fail "Release branch and workspace version differ"

: "${XIV_SIGNING_SUBKEY:?Missing signing subkey}"
: "${XIV_SIGNING_PASSPHRASE:?Missing signing passphrase}"
: "${XIV_SIGNING_FINGERPRINT:?Missing signing fingerprint}"

SIGNER="$XIV_SIGNING_FINGERPRINT"

[[ "$SIGNER" =~ ^[A-F0-9]{40}$ && "$SIGNER" != "$PRIMARY" ]] ||
    fail "Invalid signing subkey fingerprint"

[[ "$XIV_SIGNING_PASSPHRASE" != *$'\n'* ]] ||
    fail "Passphrase must be one line"

export GNUPGHOME="$(mktemp -d)"

cleanup() {
    gpgconf --kill gpg-agent >/dev/null 2>&1 || true
    rm -rf -- "$GNUPGHOME"
}

trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

printf '%s\n' "$XIV_SIGNING_SUBKEY" > "$GNUPGHOME/secret.asc"
printf '%s\n' "$XIV_SIGNING_PASSPHRASE" > "$GNUPGHOME/passphrase"

unset XIV_SIGNING_SUBKEY XIV_SIGNING_PASSPHRASE

printf 'batch\nno-tty\npinentry-mode loopback\npassphrase-file %s\n' \
    "$GNUPGHOME/passphrase" > "$GNUPGHOME/gpg.conf"

echo "=== VERIFYING SIGNING CERTIFICATE ==="

gpg --with-colons --show-keys "$KEY" |
    awk -F: -v p="$PRIMARY" -v s="$SIGNER" '
        $1=="pub" { primary++; kind="pub" }
        $1=="sub" { kind="sub" }
        $1=="fpr" && kind=="pub" {
            if ($10==p) p_ok=1
            kind=""
        }
        $1=="fpr" && kind=="sub" {
            if ($10==s) s_ok=1
            kind=""
        }
        END { exit !(primary==1 && p_ok && s_ok) }
    ' || fail "Public certificate fingerprint mismatch"

gpg --dearmor --output "$GNUPGHOME/public.gpg" "$KEY"
gpg --import "$KEY"
gpg --import "$GNUPGHOME/secret.asc"

rm -f "$GNUPGHOME/secret.asc"

gpg --with-colons --with-subkey-fingerprint --list-secret-keys |
    awk -F: -v p="$PRIMARY" -v s="$SIGNER" '
        $1=="sec" {
            primary++
            if ($15!="#") bad=1
            kind="sec"
        }
        $1=="ssb" {
            subkeys++
            if ($15!="+") bad=1
            kind="ssb"
        }
        $1=="fpr" && kind=="sec" {
            if ($10==p) p_ok=1
            kind=""
        }
        $1=="fpr" && kind=="ssb" {
            if ($10==s) s_ok=1
            kind=""
        }
        END {
            exit !(primary==1 && subkeys==1 && !bad && p_ok && s_ok)
        }
    ' || fail "Unexpected private key material"

verify_signature() {
    gpgv --keyring "$GNUPGHOME/public.gpg" \
        --status-fd 1 "$1" "$2" |
        awk -v f="$SIGNER" -v p="$PRIMARY" '
            $1=="[GNUPG:]" && $2=="VALIDSIG" &&
            $3==f && $NF==p { valid=1 }
            END { exit !valid }
        '
}

echo "=== SIGNING PREFLIGHT ==="

printf '%s\n' "Linux XIV Authenticator signing test" \
    > "$GNUPGHOME/probe"

gpg --local-user "$SIGNER!" \
    --detach-sign "$GNUPGHOME/probe"

verify_signature "$GNUPGHOME/probe.sig" "$GNUPGHOME/probe"

DEB_DIR="$(realpath -e "$1")"
RPM_DIR="$(realpath -e "$2")"

shopt -s nullglob

DEBS=("$DEB_DIR"/*_amd64.deb)
RPMS=("$RPM_DIR"/*.rpm)

[[ ${#DEBS[@]} -eq 1 && ${#RPMS[@]} -eq 1 ]] ||
    fail "Expected exactly one Debian and one RPM package"

echo "=== VERIFYING BUILD ARTIFACTS ==="

(
    cd "$DEB_DIR"
    sha256sum "$(basename "${DEBS[0]}")" | cmp - SHA256SUMS
)

(
    cd "$RPM_DIR"
    sha256sum "$(basename "${RPMS[0]}")" | cmp - SHA256SUMS
)

EXPECTED_DEB="$(python3 "$ROOT/packaging/package-version.py" deb)"
EXPECTED_RPM="$(python3 "$ROOT/packaging/package-version.py" rpm-version)"

[[ "$(dpkg-deb -f "${DEBS[0]}" Package)" == linux-xiv-authenticator ]]
[[ "$(dpkg-deb -f "${DEBS[0]}" Architecture)" == amd64 ]]
[[ "$(dpkg-deb -f "${DEBS[0]}" Version)" == "$EXPECTED_DEB" ]]

[[ "$(rpm -qp --qf '%{NAME}' "${RPMS[0]}")" == linux-xiv-authenticator ]]
[[ "$(rpm -qp --qf '%{ARCH}' "${RPMS[0]}")" == x86_64 ]]
[[ "$(rpm -qp --qf '%{VERSION}' "${RPMS[0]}")" == "$EXPECTED_RPM" ]]

mkdir -p "$ROOT/dist"

OUT="$(mktemp -d "$ROOT/dist/signed-release.XXXXXX")"

cp "${DEBS[0]}" "${RPMS[0]}" "$KEY" "$OUT/"
cd "$OUT"

echo "=== SIGNING RPM ==="

rpmsign --addsign \
    --define "_openpgp_sign gpg" \
    --key-id "$SIGNER!" \
    ./*.rpm

echo "=== VERIFYING RPM SIGNATURE ==="

RPMDB="$(mktemp -d "$GNUPGHOME/rpmdb.XXXXXX")"

rpmkeys --dbpath "$RPMDB" --import "$KEY"

rpmkeys --dbpath "$RPMDB" --checksig --verbose ./*.rpm |
    tee "$GNUPGHOME/rpm-verification.log"

grep -Ei 'signature.*: OK' "$GNUPGHOME/rpm-verification.log"

echo "=== GENERATING SIGNED CHECKSUMS ==="

sha256sum \
    *.deb \
    *.rpm \
    RPM-GPG-KEY-LinuxXIVAuthenticator.asc \
    > SHA256SUMS

gpg --local-user "$SIGNER!" \
    --armor --detach-sign SHA256SUMS

verify_signature SHA256SUMS.asc SHA256SUMS

sha256sum -c SHA256SUMS

echo "Signed release assets created successfully:"
echo "$OUT"

ls -lh
