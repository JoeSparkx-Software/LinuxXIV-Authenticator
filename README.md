# Linux XIV Authenticator

![Linux XIV Authenticator — desktop OTP for Linux](assets/lxivauthenticator.png)

A free, open-source desktop authenticator for Final Fantasy XIV, developed by **JSS Software**. Built in Rust with Iced for Linux desktops, without depending on a particular desktop environment.

Generate your one-time password (OTP) locally, copy it to the clipboard or send it directly to XIVLauncher. Keep your existing phone authenticator as a backup.

## Features

- Six-digit TOTP codes with a live 30-second countdown.
- Import a Base32 secret, standard authenticator QR image or Google Authenticator export QR image.
- One locally encrypted authenticator vault, shared between the graphical application and CLI.
- Passphrase protection, or optional hardware TPM 2.0 protection with a passphrase or PIN.
- Automatic vault locking, light and dark themes, and local authenticator deletion.
- XIVLauncher integration using its existing OTP macro listener; native and Flatpak launcher detection.
- Update notifications, without automatic downloads or installation.

## Installation

The project is currently in development. Check [Releases](https://github.com/JoeSparkx-Software/LinuxXIV-Authenticator/releases) for published packages when available, or build from source.

The package targets are Debian/Ubuntu-family distributions and Fedora on x86-64. The GUI supports X11 and Wayland. Compatibility with individual distribution versions depends on their libraries; packages are not assumed to work on every distribution.

Once you have downloaded a compatible package:

**Debian, Ubuntu, Pop!_OS**

```bash
sudo apt install ./linux-xiv-authenticator_*.deb
```

**Fedora**

```bash
sudo dnf install ./linux-xiv-authenticator-*.rpm
```

Open **Linux XIV Authenticator** from your application menu or run `xiv-auth-gui`. The CLI is available as `xiv-auth`.

Signed release publishing and a dedicated APT repository are planned; repository installation instructions will be added when those are available.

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

[Website](https://joesparkx-software.github.io/) · [GitHub](https://github.com/JoeSparkx-Software/LinuxXIV-Authenticator) · [Support on Ko-fi](https://ko-fi.com/joesparkx)

Looking for the Windows version? See [Windows XIV Authenticator](https://github.com/JoeSparkx-Software/WindowsXIV-Authenticator).
