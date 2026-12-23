use std::{
    fs::OpenOptions,
    io::{Cursor, Read},
    os::unix::fs::OpenOptionsExt,
    path::Path,
};

use image::{ImageReader, Limits};
use zeroize::Zeroizing;

use crate::{
    google_import,
    otp_import::{self, ImportedAccount},
};

const MAX_IMAGE_SIZE: u64 = 16 * 1024 * 1024;

pub fn import_image(path: &Path) -> Result<Vec<ImportedAccount>, &'static str> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| "Unable to open QR image.")?;

    let metadata = file.metadata().map_err(|_| "Unable to inspect QR image.")?;

    if !metadata.is_file() || metadata.len() > MAX_IMAGE_SIZE {
        return Err("Invalid or oversized QR image.");
    }

    let mut bytes = Zeroizing::new(Vec::new());

    file.take(MAX_IMAGE_SIZE + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "Unable to read QR image.")?;

    if bytes.len() as u64 > MAX_IMAGE_SIZE {
        return Err("QR image is too large.");
    }

    let mut reader = ImageReader::new(Cursor::new(bytes.as_slice()))
        .with_guessed_format()
        .map_err(|_| "Unrecognised image format.")?;

    let mut limits = Limits::default();
    limits.max_image_width = Some(8192);
    limits.max_image_height = Some(8192);
    limits.max_alloc = Some(128 * 1024 * 1024);

    reader.limits(limits);

    let image = reader
        .decode()
        .map_err(|_| "Unable to decode QR image.")?
        .to_luma8();

    let mut prepared = rqrr::PreparedImage::prepare(image);
    let grids = prepared.detect_grids();

    let mut accounts = Vec::new();

    eprintln!("QR grids detected: {}", grids.len());

    for grid in grids {
        let content = match grid.decode() {
            Ok((_, content)) => content,
            Err(_) => {
                eprintln!("QR grid decoding failed.");
                continue;
            }
        };

        let content = Zeroizing::new(content);

        eprintln!("QR payload decoded.");

        if content.starts_with("otpauth-migration://") {
            eprintln!("Format: Google Authenticator migration");

            match google_import::import_migration(content.as_str()) {
                Ok(imported) => accounts.extend(imported),
                Err(error) => eprintln!("Migration error: {error}"),
            }
        } else {
            eprintln!("Checking standard authenticator URI.");

            match otp_import::import_uri(content.as_str()) {
                Ok(account) => accounts.push(account),
                Err(error) => eprintln!("URI error: {error}"),
            }
        }
    }

    if accounts.is_empty() {
        return Err("No compatible authenticator QR codes found.");
    }

    Ok(accounts)
}
