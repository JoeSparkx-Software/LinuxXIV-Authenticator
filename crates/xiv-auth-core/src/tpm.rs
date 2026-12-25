use std::{fs::OpenOptions, io::ErrorKind};

use tss_esapi::{Context, constants::property_tag::PropertyTag, tcti_ldr::TctiNameConf};

#[derive(Debug)]
pub struct TpmInfo {
    pub manufacturer: String,
    pub revision: u32,
}

fn probe(tcti: TctiNameConf) -> Result<TpmInfo, &'static str> {
    let mut context = Context::new(tcti).map_err(|_| "Unable to connect to TPM.")?;

    let family = context
        .get_tpm_property(PropertyTag::FamilyIndicator)
        .map_err(|_| "Unable to identify TPM family.")?
        .ok_or("TPM family unavailable.")?;

    if family != 0x322E3000 {
        return Err("TPM 2.0 is required.");
    }

    let manufacturer = context
        .get_tpm_property(PropertyTag::Manufacturer)
        .map_err(|_| "Unable to identify TPM manufacturer.")?
        .ok_or("TPM manufacturer unavailable.")?;

    let revision = context
        .get_tpm_property(PropertyTag::Revision)
        .map_err(|_| "Unable to identify TPM revision.")?
        .ok_or("TPM revision unavailable.")?;

    let permanent = context
        .get_tpm_property(PropertyTag::Permanent)
        .map_err(|_| "Unable to check TPM lockout status.")?
        .ok_or("TPM lockout status unavailable.")?;

    if is_locked_out(permanent) {
        return Err(
            "TPM is locked after failed authentication attempts. Wait for recovery or consult your administrator.",
        );
    }

    Ok(TpmInfo {
        manufacturer: String::from_utf8_lossy(&manufacturer.to_be_bytes())
            .trim_end_matches('\0')
            .trim_end()
            .to_owned(),
        revision,
    })
}

// TPMA_PERMANENT.inLockout is bit 9 (TPM 2.0 Library, Part 2).
fn is_locked_out(permanent: u32) -> bool {
    permanent & (1 << 9) != 0
}

fn device_error(kind: ErrorKind) -> &'static str {
    match kind {
        ErrorKind::NotFound => "TPM device /dev/tpmrm0 is unavailable.",
        ErrorKind::PermissionDenied => {
            "TPM access denied. Ask your administrator to enable TPM access (see setup guide), then sign in again."
        }
        _ => "Unable to open TPM device /dev/tpmrm0.",
    }
}

pub fn probe_hardware() -> Result<TpmInfo, &'static str> {
    // Check OS access before TSS can turn the underlying error into an opaque code.
    drop(
        OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/tpmrm0")
            .map_err(|error| device_error(error.kind()))?,
    );

    let tcti = "device:/dev/tpmrm0"
        .parse::<TctiNameConf>()
        .map_err(|_| "Invalid TPM device configuration.")?;

    probe(tcti)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identifies_lockout_flag() {
        assert!(!is_locked_out(1 << 2)); // lockoutAuthSet alone is not lockout
        assert!(is_locked_out(1 << 9));
        assert!(is_locked_out((1 << 2) | (1 << 9)));
    }

    #[test]
    fn distinguishes_missing_device_and_permissions() {
        assert!(device_error(ErrorKind::NotFound).contains("unavailable"));
        assert!(device_error(ErrorKind::PermissionDenied).contains("access denied"));
    }

    #[test]
    #[ignore = "Requires the isolated software TPM"]
    fn probe_emulator() {
        let tcti = "swtpm:host=127.0.0.1,port=23210"
            .parse::<TctiNameConf>()
            .unwrap();

        let info = probe(tcti).unwrap();

        println!("TPM manufacturer: {}", info.manufacturer);
        println!("TPM revision: {}", info.revision);

        assert_eq!(info.manufacturer, "IBM");
    }
}

#[cfg(test)]
mod storage_tests {
    use tss_esapi::{
        Context,
        interface_types::{key_bits::RsaKeyBits, resource_handles::Hierarchy},
        structures::{Public, RsaExponent, SymmetricDefinitionObject},
        tcti_ldr::TctiNameConf,
        utils::create_restricted_decryption_rsa_public,
    };

    fn create_parent() -> Public {
        let tcti = "swtpm:host=127.0.0.1,port=23210"
            .parse::<TctiNameConf>()
            .unwrap();

        let mut context = Context::new(tcti).unwrap();

        let template = create_restricted_decryption_rsa_public(
            SymmetricDefinitionObject::AES_256_CFB,
            RsaKeyBits::Rsa2048,
            RsaExponent::default(),
        )
        .unwrap();

        let parent = context
            .execute_with_nullauth_session(|ctx| {
                ctx.create_primary(Hierarchy::Owner, template, None, None, None, None)
            })
            .unwrap();

        let public = parent.out_public;

        context.flush_context(parent.key_handle.into()).unwrap();

        public
    }

    #[test]
    #[ignore = "Requires the isolated software TPM"]
    fn recreates_storage_parent() {
        let first = create_parent();
        let second = create_parent();

        assert_eq!(first, second);

        println!("TPM storage parent successfully recreated.");
    }
}

#[cfg(test)]
#[path = "tpm_sealing_tests.rs"]
mod sealing_tests;
