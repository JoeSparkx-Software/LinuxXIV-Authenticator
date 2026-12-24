# Linux XIV Authenticator

![Linux XIV Authenticator — desktop OTP for Linux](assets/lxivauthenticator.png)

A free, open-source desktop authenticator for Final Fantasy XIV, developed by **JSS Software**. Built in Rust with Iced for Linux desktops, without depending on a particular desktop environment.

Generate your one-time password (OTP) locally, copy it to the clipboard or send it directly to XIVLauncher. Keep your existing phone authenticator as a backup.

[Project website](https://joesparkx-software.github.io/linux-xiv-authenticator/) · **Using Windows?** [Windows XIV Authenticator](https://github.com/JoeSparkx-Software/WindowsXIV-Authenticator) ([Windows project website](https://joesparkx-software.github.io/windows-xiv-authenticator/))

## Features

- Six-digit TOTP codes with a live 30-second countdown.
- Import a Base32 secret, standard authenticator QR image or Google Authenticator export QR image.
- One locally encrypted authenticator vault, shared between the graphical application and CLI.
- Passphrase protection, or optional hardware TPM 2.0 protection with a passphrase or PIN.
- Automatic vault locking, light and dark themes, and local authenticator deletion.
- XIVLauncher integration using its existing OTP macro listener; native and Flatpak launcher detection.
- Update notifications, without automatic downloads or installation.

## Installation

The signed APT repository is recommended for compatible Debian-based Linux distributions. Packages currently target AMD64 (Ubuntu 24.04 build) and x86-64 Fedora (Fedora 44 build). Pop!_OS has been tested during development. The GUI supports X11 and Wayland; compatibility depends on the distribution's system libraries.

### Debian, Ubuntu and Pop!_OS — APT repository

Install `curl` and `gnupg` if required, then run the following in Bash. The script checks the published primary fingerprint before installing the public key.

```bash
(
    set -euo pipefail
    BASE="https://joesparkx-software.github.io/LinuxXIV-Authenticator-APT"
    TMP="$(mktemp -d)"
    trap 'rm -rf -- "$TMP"' EXIT

    curl -fsSL "$BASE/linux-xiv-authenticator.gpg" -o "$TMP/key.gpg"

    ACTUAL="$(gpg --batch --show-keys --with-colons "$TMP/key.gpg" |
        awk -F: '$1=="pub" {n++; p=1} $1=="fpr" && p {f=$10; p=0} END {if(n==1) print f; else exit 1}')"

    test "$ACTUAL" = "5F24C34BD29333E7D2CDAE2661A353979B9853F9"

    sudo install -Dm644 "$TMP/key.gpg" /etc/apt/keyrings/linux-xiv-authenticator.gpg

    sudo tee /etc/apt/sources.list.d/linux-xiv-authenticator.sources >/dev/null <<'EOF'
Types: deb
URIs: https://joesparkx-software.github.io/LinuxXIV-Authenticator-APT
Suites: stable
Components: main
Architectures: amd64
Signed-By: /etc/apt/keyrings/linux-xiv-authenticator.gpg
EOF

    sudo apt update
    sudo apt install linux-xiv-authenticator
)
```

Update through your normal system updates, or run:

```bash
sudo apt update
sudo apt install --only-upgrade linux-xiv-authenticator
```

[APT installation, updates and removal guide](https://joesparkx-software.github.io/LinuxXIV-Authenticator-APT/)

### Manual packages (Debian and Fedora)

Download the compatible package, public certificate, `SHA256SUMS` and `SHA256SUMS.asc` from [GitHub Releases](https://github.com/JoeSparkx-Software/LinuxXIV-Authenticator/releases). Verify the signing certificate against the published primary fingerprint:

`5F24C34BD29333E7D2CDAE2661A353979B9853F9`

From the directory containing the downloaded files, check the certificate, signed checksum manifest and the checksum of the package you intend to install:

```bash
(
    set -euo pipefail
    KEY="RPM-GPG-KEY-LinuxXIVAuthenticator.asc"
    TMP="$(mktemp -d)"
    trap 'rm -rf -- "$TMP"' EXIT

    ACTUAL="$(gpg --batch --show-keys --with-colons "$KEY" |
        awk -F: '$1=="pub" {n++; p=1} $1=="fpr" && p {f=$10; p=0} END {if(n==1) print f; else exit 1}')"

    test "$ACTUAL" = "5F24C34BD29333E7D2CDAE2661A353979B9853F9"
    gpg --dearmor --output "$TMP/key.gpg" "$KEY"
    gpgv --keyring "$TMP/key.gpg" SHA256SUMS.asc SHA256SUMS
    sha256sum --ignore-missing --check SHA256SUMS
)
```

Ensure your intended package appears in the verification output with `OK` before installing it.

**Debian package:**

```bash
sudo apt install ./linux-xiv-authenticator_*.deb
```

**Fedora RPM:**

```bash
sudo rpm --import RPM-GPG-KEY-LinuxXIVAuthenticator.asc
rpmkeys --checksig --verbose ./linux-xiv-authenticator-*.rpm
sudo dnf install ./linux-xiv-authenticator-*.rpm
```

Only install the RPM if its signature verifies successfully. The release workflow signs RPMs natively and both formats are covered by the signed checksum manifest.

Open **Linux XIV Authenticator** from your application menu or run `xiv-auth-gui`. The CLI is available as `xiv-auth`.

## Getting started

1. Open the application and import a QR image or enter the Base32 secret from your existing authenticator.
2. Choose a vault protection method and create your encrypted vault.
3. Unlock the vault to display your OTP.
4. Copy the code or send it to XIVLauncher.

For XIVLauncher, enable OTP macros in its settings and ensure OTP login is enabled for your account. To use **Launch XIV & Send OTP**, also enable automatic login so the launcher reaches the OTP prompt.

**Keep a working backup authenticator.** This application does not manage your Square Enix account, store your login password or recover lost TOTP secrets.

## Documentation

- [Setup and installation](docs/SETUP.md)
- [Command-line interface](docs/CLI.md)
- [Security and vault design](docs/SECURITY.md)

## Build from source

Install a current stable Rust toolchain and the distribution dependencies listed in the [setup guide](docs/SETUP.md#building-from-source).

```bash
cargo build --release --workspace --all-features --locked
cargo run -p xiv-auth-gui --features tpm
```

To build without TPM support, omit the feature flags. The password-protected vault remains available.

The workspace separates the reusable core, command-line interface and Iced graphical interface:

| Crate | Purpose |
| --- | --- |
| `xiv-auth-core` | TOTP, QR import, cryptography, vault storage and launcher integration |
| `xiv-auth-cli` | Terminal setup and OTP generation |
| `xiv-auth-gui` | Desktop interface |

Contributions and bug reports are welcome. Please never include real OTP secrets, QR images, vault contents or passphrases in issues.

## Licence

Copyright © 2026 JSS Software / JoeSparkx.

Released under the **GNU Affero General Public License v3.0 or later (AGPL-3.0-or-later)**. See [LICENSE](LICENSE).

This is an independent community project, not affiliated with Square Enix or the XIVLauncher developers.

[Project website](https://joesparkx-software.github.io/linux-xiv-authenticator/) · [JSS Software](https://joesparkx-software.github.io/) · [GitHub](https://github.com/JoeSparkx-Software/LinuxXIV-Authenticator) · [Support on Ko-fi](https://ko-fi.com/joesparkx)

