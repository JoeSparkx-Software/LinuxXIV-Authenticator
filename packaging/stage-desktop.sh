#!/usr/bin/env bash

set -euo pipefail
umask 022

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
STAGE="$(realpath -e -- "${1:?Staging directory required}")"

APP_ID="io.github.JoeSparkx_Software.LinuxXIVAuthenticator"

[[ "$STAGE" != "/" ]]

install -Dm755 \
    "$ROOT/target/release/xiv-auth-gui" \
    "$STAGE/usr/bin/xiv-auth-gui"

install -Dm755 \
    "$ROOT/target/release/xiv-auth" \
    "$STAGE/usr/bin/xiv-auth"

install -Dm644 \
    "$ROOT/packaging/desktop/$APP_ID.desktop" \
    "$STAGE/usr/share/applications/$APP_ID.desktop"

for size in 48 64 128 256
do
    ICON_DIR="$STAGE/usr/share/icons/hicolor/${size}x${size}/apps"

    mkdir -p "$ICON_DIR"

    /usr/bin/python3 - \
        "$ROOT/assets/xivauthenticator.png" \
        "$ICON_DIR/$APP_ID.png" \
        "$size" <<'PY'
from PIL import Image
import sys

source, destination, size = sys.argv[1:]
size = int(size)

image = Image.open(source).convert("RGBA")
image.thumbnail((size, size), Image.Resampling.LANCZOS)

canvas = Image.new("RGBA", (size, size))
canvas.paste(image, (
    (size - image.width) // 2,
    (size - image.height) // 2,
))
canvas.save(destination)
PY
done

install -Dm644 \
    "$ROOT/LICENSE" \
    "$STAGE/usr/share/doc/linux-xiv-authenticator/LICENSE"

install -Dm644 \
    "$ROOT/COPYRIGHT" \
    "$STAGE/usr/share/doc/linux-xiv-authenticator/copyright"

desktop-file-validate \
    "$STAGE/usr/share/applications/$APP_ID.desktop"

echo "Desktop staging completed: $STAGE"
