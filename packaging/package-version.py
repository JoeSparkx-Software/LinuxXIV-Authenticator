#!/usr/bin/env python3

import re
import sys
import tomllib
from pathlib import Path

root = Path(__file__).resolve().parents[1]

with (root / "Cargo.toml").open("rb") as file:
    version = tomllib.load(file)["workspace"]["package"]["version"]

match = re.fullmatch(
    r"(\d+\.\d+\.\d+)(?:-(alpha|beta|rc)\.(\d+))?",
    version,
)

if not match:
    raise SystemExit(f"Unsupported version: {version}")

base, channel, number = match.groups()

values = {
    "semver": version,
    "deb": f"{base}~{channel}.{number}" if channel else base,
    "rpm-version": base,
    "rpm-release": f"0.1.{channel}.{number}" if channel else "1",
}

if len(sys.argv) != 2 or sys.argv[1] not in values:
    raise SystemExit(
        "Usage: package-version.py <semver|deb|rpm-version|rpm-release>"
    )

print(values[sys.argv[1]])
