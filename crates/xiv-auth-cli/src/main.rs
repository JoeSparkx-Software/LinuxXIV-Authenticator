use std::{env, process::ExitCode};

use xiv_auth_core::vault_store::{AuthenticatorVault, default_vault_path};
use zeroize::Zeroizing;

fn prompt_secret(prompt: &str) -> Result<Zeroizing<String>, &'static str> {
    rpassword::prompt_password(prompt)
        .map(Zeroizing::new)
        .map_err(|_| "Unable to read secure terminal input.")
}

fn initialise(tpm: bool, pin: bool) -> Result<(), String> {
    if tpm && !cfg!(feature = "tpm") {
        return Err("This build does not include TPM support.".into());
    }
    let path = default_vault_path()?;

    if path
        .try_exists()
        .map_err(|_| "Unable to check vault location.")?
    {
        return Err("An authenticator vault already exists.".into());
    }

    eprintln!("Linux XIV Authenticator setup");
    if pin {
        eprintln!("Creating a TPM PIN-protected vault.");
    } else if tpm {
        eprintln!("Creating a TPM-protected vault.");
    } else {
        eprintln!("Creating a password-protected vault.");
    }
    eprintln!("Keep your existing phone authenticator as a backup.");

    let secret = prompt_secret("Base32 secret: ")?;

    let password = prompt_secret(if pin { "New PIN: " } else { "New passphrase: " })?;

    let confirmation = prompt_secret(if pin {
        "Confirm PIN: "
    } else {
        "Confirm passphrase: "
    })?;

    if password.as_str() != confirmation.as_str() {
        return Err("Credentials do not match.".into());
    }

    let vault = if tpm {
        #[cfg(feature = "tpm")]
        {
            if pin {
                AuthenticatorVault::create_tpm_pin(secret.as_str(), password.as_str())?
            } else {
                AuthenticatorVault::create_tpm(secret.as_str(), password.as_str())?
            }
        }

        #[cfg(not(feature = "tpm"))]
        {
            return Err("TPM support is unavailable.".into());
        }
    } else {
        AuthenticatorVault::create_password(secret.as_str(), password.as_str())?
    };

    vault.save_new(&path)?;

    eprintln!("Authenticator vault created successfully.");
    eprintln!("Location: {}", path.display());

    Ok(())
}

fn generate_code() -> Result<(), String> {
    let path = default_vault_path()?;
    let vault = AuthenticatorVault::load(&path)?;

    let password = prompt_secret(if vault.uses_pin() {
        "Vault PIN: "
    } else {
        "Vault passphrase: "
    })?;

    let otp = vault.generate_otp(password.as_str())?;

    println!("{}", otp.code);

    Ok(())
}

fn show_help() {
    println!(
        "Linux XIV Authenticator

Usage:
  xiv-auth init        Create a password-protected vault
  xiv-auth init-tpm    Create a TPM-protected vault
  xiv-auth init-tpm-pin Create a TPM PIN-protected vault
  xiv-auth code        Generate the current OTP
  xiv-auth path        Display the vault location
  xiv-auth --version   Display version
  xiv-auth --help      Display this help"
    );
}

fn run() -> Result<(), String> {
    let mut args = env::args_os().skip(1);
    let command = args.next();

    if args.next().is_some() {
        return Err("Unexpected command arguments.".into());
    }

    match command.as_deref().and_then(|s| s.to_str()) {
        Some("init") => initialise(false, false),
        Some("init-tpm") => initialise(true, false),
        Some("init-tpm-pin") => initialise(true, true),
        Some("code") => generate_code(),

        Some("path") => {
            println!("{}", default_vault_path()?.display());
            Ok(())
        }

        Some("--version") | Some("-V") => {
            println!("xiv-auth {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }

        Some("--help") | Some("-h") => {
            show_help();
            Ok(())
        }

        None if command.is_none() => {
            show_help();
            Ok(())
        }

        _ => Err("Unknown command. Use xiv-auth --help.".into()),
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("Error: {error}");
            ExitCode::FAILURE
        }
    }
}
