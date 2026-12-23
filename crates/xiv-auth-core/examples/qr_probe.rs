use std::{env, path::PathBuf, process::ExitCode};

use xiv_auth_core::qr_import;

fn main() -> ExitCode {
    let Some(path) = env::args_os().nth(1) else {
        eprintln!("Usage: qr_probe <image path>");
        return ExitCode::FAILURE;
    };

    match qr_import::import_image(&PathBuf::from(path)) {
        Ok(accounts) => {
            println!("QR import successful.");
            println!("Compatible accounts: {}", accounts.len());

            for (index, account) in accounts.iter().enumerate() {
                println!("{}. {}", index + 1, account.display_name());
            }

            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("Import failed: {error}");
            ExitCode::FAILURE
        }
    }
}
