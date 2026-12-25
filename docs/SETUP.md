# Linux XIV Authenticator — setup

This guide covers the Rust/Iced Linux application. It is not an installation guide for the separate Windows version.

## Installation

For Debian, Ubuntu and Pop!_OS, the recommended method is the [signed APT repository](https://joesparkx-software.github.io/LinuxXIV-Authenticator-APT/). Follow the [README installation guide](../README.md#installation) for fingerprint verification, setup and updates.

For manual installation, download a compatible package and signed checksum manifest from [GitHub Releases](https://github.com/JoeSparkx-Software/LinuxXIV-Authenticator/releases). Verify the signature and package checksum as described in the README before installing.

Install the downloaded package from the directory containing it:

```bash
# Debian, Ubuntu and Pop!_OS
sudo apt install ./linux-xiv-authenticator_*.deb

# Fedora
sudo dnf install ./linux-xiv-authenticator-*.rpm
```

Use the command for your distribution only. Install a package built for a compatible distribution and architecture; do not force incompatible library dependencies. Current CI targets Ubuntu 24.04 (Debian package) and Fedora 44 (RPM), both x86-64. Pop!_OS has been used in development. Broader distribution and architecture support is not guaranteed.

Open Linux XIV Authenticator from your applications menu, or use:

```bash
xiv-auth-gui
```

Do not run the application as root. If you prefer a terminal, see the [CLI guide](CLI.md).

## Set up an authenticator

Keep your existing phone authenticator working throughout setup. You need the existing TOTP secret, not a six-digit code. The secret is the shared key that generates successive codes.

On the Authenticator page, either:

- Enter the Base32 secret manually.
- Choose **Import QR image** and select a PNG, JPEG or WebP image containing a compatible authenticator QR code.

The application accepts standard TOTP provisioning QR codes and Google Authenticator migration QR codes (versions 1 and 2). When the file contains multiple compatible accounts, choose the account you want to store. The current vault stores **one account**, not an entire password-manager collection.

Only SHA-1 TOTP with six digits and a 30-second period is supported. HOTP and other configurations are not supported. Importing an existing secret does not transfer or delete it from your phone. If you cannot export your existing secret, consult your authenticator's instructions or Square Enix account recovery/setup guidance; do not remove your working authenticator just to test this application.

Choose your protection method:

| Method | Requirements |
| --- | --- |
| Passphrase | At least 12 characters; no TPM required |
| TPM + Passphrase | Accessible TPM 2.0 and a passphrase of at least 12 characters |
| TPM + PIN | Accessible TPM 2.0 and a PIN of 6–12 ASCII digits |

Use a unique passphrase or PIN. The app does not authenticate against PAM, sudo or your desktop account; your vault credential is separate. TPM choices are only usable in a TPM-enabled build with access to the device.

Enter and confirm your credential, then select **Create encrypted vault**. Unlock if prompted. Compare the displayed code with your existing authenticator before relying on the new one.

QR images contain the underlying secret. Keep them private; after import, remove unnecessary copies, including cloud-synced copies where applicable.

## Daily use

- **Unlock vault** — enter the credential chosen at setup.
- **Copy OTP** — copy the current code to the system clipboard.
- **Send to XIVLauncher** — deliver a code to a launcher already waiting for OTP.
- **Launch XIV & Send OTP** — start the detected launcher and wait for its OTP listener.
- **Lock vault** — return to the locked state.

The countdown shows when the code will change. Wait for a fresh code if it is about to expire. Repeatedly submitting the same code may fail; check your system clock and wait for a new one.

### XIVLauncher configuration

1. Install [XIVLauncher](https://github.com/goatcorp/XIVLauncher.Core) and set up your Square Enix account with OTP enabled.
2. In XIVLauncher settings, enable **OTP macros**.
3. For automatic launch and delivery, enable **Log in automatically**.
4. Unlock Linux XIV Authenticator and select **Launch XIV & Send OTP**, or start XIVLauncher yourself, wait for its OTP prompt and select **Send to XIVLauncher**.

The integration uses the existing local OTP macro listener at TCP port 4646. It does not require a provider DLL or store your Square Enix login credentials.

The application checks for Flatpak `dev.goats.xivlauncher` first and otherwise tries `xivlauncher` on PATH. Automatic launching of arbitrary AppImages or custom executable paths is not currently implemented. You can launch those manually and use the send button if the macro listener is available.

A successful send means the local launcher acknowledged the request, not that Square Enix accepted the login. If login fails, verify the correct account, clock and code before trying again.

### Settings and deletion

The Settings page provides dark/light themes and automatic locking after 1, 5, 15 or 30 minutes from unlock.

To remove the stored secret, choose **Reset authenticator vault** in Settings (or **Forgot PIN or passphrase? Reset vault** on the locked screen). Verify your backup authenticator works, type `RESET`, and confirm. Reset is available even if the vault is locked or unreadable. It removes only the local vault, not the authenticator registered with Square Enix or the TPM configuration, and cannot be undone within this application.

Keep a verified backup before deleting or changing protection methods. There is currently no in-place change of vault protection method or recovery of the original secret from a forgotten credential. Reset allows you to import your backup authenticator and create a new vault.

## TPM troubleshooting

The optional TPM backend opens `/dev/tpmrm0` as your normal user. A TPM may be physically present but inaccessible due to distribution permissions or firmware configuration.

Check that the device exists and is accessible:

```bash
ls -l /dev/tpmrm0
id
tpm2_getcap -T device:/dev/tpmrm0 properties-fixed
```

The last command requires the distribution's `tpm2-tools` package. A permission-denied error is not proof of a missing TPM. The GUI hides TPM protection choices when the hardware is inaccessible or locked and offers a **Recheck TPM** button. A locked TPM vault remains available for reset but cannot be unlocked until access is restored.

### Optional persistent TPM access

On distributions where `/dev/tpmrm0` is owned by the `tss` group (including the tested Pop!_OS setup), the system administrator can explicitly grant access to a designated user. Verify the device ownership above and that the group exists with `getent group tss`. If appropriate for your system:

```bash
sudo usermod -aG tss "$(id -un)"
```

Sign out of all sessions and back in (or reboot), then repeat the access check without sudo. This grants the user ongoing TPM access shared with other processes running as that user, not an application-specific permission. It is optional and never performed automatically by the installer. See [upstream TPM2-TSS guidance](https://github.com/tpm2-software/tpm2-tss/blob/master/INSTALL.md). Consult your distribution or system administrator if the ownership or group differs.

To revoke the membership you added, use `sudo gpasswd -d "$(id -un)" tss` and sign out again.
Do not make the device world-writable, run the GUI as root, clear the TPM or change its hierarchy configuration for this application. If you cannot use TPM protection, select the passphrase-only option during initial setup.

Check lockout status with `sudo tpm2_getcap -T device:/dev/tpmrm0 properties-variable` if normal access is unavailable, or omit sudo if you have access. Inspect `inLockout` and `TPM2_PT_LOCKOUT_COUNTER`. This is a read-only check. Do not clear the TPM or change its lockout settings.

TPM-protected vaults depend on the original hardware and correct credential. Repeated wrong credentials can trigger the TPM's shared dictionary-attack lockout. Do not repeatedly guess or reset the TPM to recover a vault. See [Security](SECURITY.md).

## Data locations

| Data | Default path |
| --- | --- |
| Encrypted vault | `~/.local/share/xiv-authenticator/vault.json` |
| GUI preferences | `~/.config/xiv-authenticator/settings.json` |

The application honours `XDG_DATA_HOME` and `XDG_CONFIG_HOME`. The CLI's `xiv-auth path` prints the actual vault path. The Windows vault format is not supported; import the original authenticator secret or QR image instead.

## Updates

The application checks GitHub Releases for newer compatible versions on startup. Open **About → Check for updates** to check manually and **View releases** to visit the download page.

Updates are not installed by the application. If you installed from the signed APT repository, use `sudo apt update` followed by `sudo apt install --only-upgrade linux-xiv-authenticator`, or your normal system update tool. For manually downloaded packages, verify each new release before installation. See the [APT guide](https://joesparkx-software.github.io/LinuxXIV-Authenticator-APT/).

## Building from source

Use a current stable Rust toolchain (Rust 2024 edition support is required). The GUI uses Iced with the software renderer and X11/Wayland support.

### Debian/Ubuntu family

```bash
sudo apt update
sudo apt install build-essential pkg-config dpkg-dev desktop-file-utils \
    python3-pil libtss2-dev libwayland-dev libxkbcommon-dev \
    libxkbcommon-x11-dev libx11-dev libxi-dev libxcursor-dev \
    libxrandr-dev libfontconfig1-dev libfreetype6-dev libdbus-1-dev
```

### Fedora

```bash
sudo dnf install gcc gcc-c++ pkgconf-pkg-config \
    tpm2-tss-devel wayland-devel libxkbcommon-devel libxkbcommon-x11-devel \
    libX11-devel libXi-devel libXcursor-devel libXrandr-devel \
    fontconfig-devel freetype-devel dbus-devel python3-pillow \
    desktop-file-utils rpm-build redhat-rpm-config
```

Package names can differ between distribution versions. TPM development libraries are needed for TPM-enabled builds; the password-only application does not require that feature.

From the repository root:

```bash
cargo fmt --all -- --check
cargo check --workspace --locked
cargo test --workspace --all-features --locked
cargo clippy --workspace --all-features --all-targets --locked -- -D warnings
cargo build --release --workspace --all-features --locked

# Run graphical app
cargo run -p xiv-auth-gui --features tpm

# Create a package on the corresponding distribution
./packaging/debian/build-deb.sh
# OR
./packaging/rpm/build-rpm.sh
```

Packages are written to `dist/`. Build on a suitable target environment to avoid linking against newer system libraries than your intended users have.

For development without using your real vault, create a separate data/config directory:

```bash
TEST_DIR=$(mktemp -d)
XDG_DATA_HOME="$TEST_DIR/data" XDG_CONFIG_HOME="$TEST_DIR/config" \
    cargo run -p xiv-auth-gui --features tpm
```

Use a synthetic test secret, never your actual production secret in automated tests. TPM emulator tests are intentionally ignored by default and require an isolated software TPM.
