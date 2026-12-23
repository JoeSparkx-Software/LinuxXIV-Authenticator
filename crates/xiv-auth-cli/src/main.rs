use std::{env, process::ExitCode};

use xiv_auth_core::vault_store::{AuthenticatorVault, default_vault_path};
use zeroize::Zeroizing;

fn prompt_secret(prompt: &str) -> Result<Zeroizing<String>, &'static str> {
    rpassword::prompt_password(prompt)
        .map(Zeroizing::new)
        .map_err(|_| "Unable to read secure terminal input.")
}

fn initialise() -> Result<(), &'static str> {
    let path = default_vault_path()?;

    if path
        .try_exists()
        .map_err(|_| "Unable to check vault location.")?
    {
        return Err("An authenticator vault already exists.");
    }

    eprintln!("Linux XIV Authenticator setup");
    eprintln!("Creating a password-protected vault.");
    eprintln!("Keep your existing phone authenticator as a backup.");

    let secret = prompt_secret("Base32 secret: ")?;

    let password = prompt_secret("New passphrase: ")?;
    let confirmation = prompt_secret("Confirm passphrase: ")?;

    if password.as_str() != confirmation.as_str() {
        return Err("Passphrases do not match.");
    }

    let vault = AuthenticatorVault::create_password(secret.as_str(), password.as_str())?;

    vault.save_new(&path)?;

    eprintln!("Authenticator vault created successfully.");
    eprintln!("Location: {}", path.display());

    Ok(())
}

fn generate_code() -> Result<(), &'static str> {
    let path = default_vault_path()?;
    let vault = AuthenticatorVault::load(&path)?;

    let password = prompt_secret("Vault passphrase: ")?;

    let otp = vault.generate_otp(password.as_str())?;

    println!("{}", otp.code);

    Ok(())
}

fn show_help() {
    println!(
        "Linux XIV Authenticator

Usage:
  xiv-auth init        Create an authenticator vault
  xiv-auth code        Generate the current OTP
  xiv-auth path        Display the vault location
  xiv-auth --version   Display version
  xiv-auth --help      Display this help"
    );
}

fn run() -> Result<(), &'static str> {
    let mut args = env::args_os().skip(1);
    let command = args.next();

    if args.next().is_some() {
        return Err("Unexpected command arguments.");
    }

    match command.as_deref().and_then(|s| s.to_str()) {
        Some("init") => initialise(),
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

        _ => Err("Unknown command. Use xiv-auth --help."),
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
