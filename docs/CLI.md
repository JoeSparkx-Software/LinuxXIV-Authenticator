# Linux XIV Authenticator — CLI

The `xiv-auth` executable provides terminal access to the same encrypted vault used by the graphical application. It is installed alongside `xiv-auth-gui` by the Linux packages.

## Commands

| Command | Purpose |
| --- | --- |
| `xiv-auth init` | Create a passphrase-protected vault |
| `xiv-auth init-tpm` | Create a TPM + passphrase vault |
| `xiv-auth init-tpm-pin` | Create a TPM + PIN vault |
| `xiv-auth code` | Unlock the vault and print the current six-digit OTP |
| `xiv-auth path` | Print the current vault path |
| `xiv-auth --version` | Print the CLI version |
| `xiv-auth --help` | Display available commands |

TPM commands require a build with the `tpm` feature and access to the hardware TPM. Passphrase-only mode works without TPM support.

## Initialise

```bash
xiv-auth init
```

The CLI prompts for the Base32 secret, passphrase and confirmation. Secrets and credentials are read using hidden terminal input, not command arguments. The passphrase must be at least 12 characters.

Alternatively:

```bash
xiv-auth init-tpm
# OR
xiv-auth init-tpm-pin
```

TPM PINs contain 6–12 ASCII digits. Leading zeroes are valid. The PIN is a vault credential, not the system login PIN or sudo password. Choose one setup command only; existing vaults will not be overwritten.

## Retrieve the current OTP

```bash
xiv-auth code
```

Enter the vault credential when prompted. On success, standard output contains just the six-digit code and a newline. Preserve leading zeroes by treating the result as a string. Errors are written to standard error and the command exits unsuccessfully.

The code is generated from the current system time and is valid for the remainder of its 30-second period. A code near expiry may need to be regenerated.

The CLI requires interactive credential entry; it does not accept passphrases, PINs or secrets as command-line flags. Do not add real credentials to shell scripts, shell history, environment variables or logs. There is no persistent unlocked CLI session. QR import, launcher sending, settings and deletion are provided by the graphical application, not the current CLI.

## Exit status

- `0`: successful command.
- `1`: failure (invalid arguments, missing vault, incorrect credential, failed TPM operation or another error).

The CLI does not distinguish each error with a separate numeric exit code.

## Shared storage

```bash
xiv-auth path
```

The default location is `~/.local/share/xiv-authenticator/vault.json`, or the corresponding directory under `XDG_DATA_HOME`. Both interfaces use this vault. An existing vault may be opened by either interface if the appropriate protection backend and credential are available.

To test without changing a real vault:

```bash
TEST_DIR=$(mktemp -d)
XDG_DATA_HOME="$TEST_DIR" xiv-auth init
XDG_DATA_HOME="$TEST_DIR" xiv-auth code
```

Use a synthetic secret, for example the public RFC test secret `GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ`, only for development. Never register this public value with a real account.

## Run from source

```bash
cargo run -p xiv-auth-cli -- --help
cargo run -p xiv-auth-cli --features tpm -- init-tpm
cargo run -p xiv-auth-cli --features tpm -- code
```

See the [setup guide](SETUP.md) for build dependencies and the [security guide](SECURITY.md) for vault protection details.
