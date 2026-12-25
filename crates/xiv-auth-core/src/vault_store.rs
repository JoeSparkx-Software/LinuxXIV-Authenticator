use serde::{Deserialize, Serialize};
use std::{
    fs::{self, DirBuilder, File, OpenOptions},
    io::{ErrorKind, Read},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};
use tempfile::NamedTempFile;
use zeroize::Zeroizing;

use crate::{
    password_protector::{self, PasswordProtectedKey},
    totp::{self, OtpCode},
    vault_crypto::{self, EncryptedPayload},
};

#[cfg(feature = "tss-esapi")]
use crate::tpm_protector::{self, TpmPassphraseProtectedKey};

const VAULT_VERSION: u32 = 1;
const MAX_VAULT_SIZE: u64 = 65_536;
const MAX_SECRET_SIZE: usize = 1024;
const SECRET_CONTEXT: &[u8] = b"xiv-auth:vault:secret:v1";

#[derive(Serialize, Deserialize)]
#[serde(tag = "mode", content = "data", rename_all = "snake_case")]
enum KeyProtection {
    Password(PasswordProtectedKey),
    #[cfg(feature = "tss-esapi")]
    Tpm(TpmPassphraseProtectedKey),
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthenticatorVault {
    version: u32,
    protection: KeyProtection,
    secret: EncryptedPayload,
}

pub fn default_vault_path() -> Result<PathBuf, &'static str> {
    let data_dir = dirs::data_local_dir().ok_or("Unable to locate user data directory.")?;

    Ok(data_dir.join("xiv-authenticator").join("vault.json"))
}

fn check_directory(path: &Path) -> Result<(), &'static str> {
    let metadata = fs::symlink_metadata(path).map_err(|_| "Unable to inspect vault directory.")?;

    if !metadata.is_dir() || metadata.permissions().mode() & 0o077 != 0 {
        return Err("Vault directory permissions are unsafe.");
    }

    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VaultProtectionMode {
    Password,
    Tpm,
}

pub struct UnlockedVault {
    secret: Zeroizing<Vec<u8>>,
}

impl UnlockedVault {
    pub fn generate_otp(&self) -> Result<OtpCode, String> {
        let secret_text = std::str::from_utf8(self.secret.as_slice())
            .map_err(|_| "Invalid authenticator secret.")?;

        totp::generate(secret_text).map_err(str::to_owned)
    }
}

impl AuthenticatorVault {
    pub fn delete_saved(path: &Path) -> Result<(), &'static str> {
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .ok_or("Invalid vault path.")?;

        check_directory(parent)?;

        let metadata =
            fs::symlink_metadata(path).map_err(|_| "Unable to inspect authenticator vault.")?;

        if !metadata.is_file() || metadata.permissions().mode() & 0o077 != 0 {
            return Err("Vault file permissions are unsafe.");
        }

        fs::remove_file(path).map_err(|_| "Unable to delete authenticator vault.")
    }

    pub fn unlock(&self, passphrase: &str) -> Result<UnlockedVault, String> {
        Ok(UnlockedVault {
            secret: self.decrypt_secret(passphrase)?,
        })
    }

    pub fn protection_mode(&self) -> VaultProtectionMode {
        match &self.protection {
            KeyProtection::Password(_) => VaultProtectionMode::Password,
            #[cfg(feature = "tss-esapi")]
            KeyProtection::Tpm(_) => VaultProtectionMode::Tpm,
        }
    }

    #[cfg(feature = "tss-esapi")]
    pub fn create_tpm(secret: &str, passphrase: &str) -> Result<Self, String> {
        Self::create_tpm_using(secret, passphrase, tpm_protector::protect_with_passphrase)
    }

    #[cfg(feature = "tss-esapi")]
    pub fn create_tpm_pin(secret: &str, pin: &str) -> Result<Self, String> {
        Self::create_tpm_using(secret, pin, tpm_protector::protect_with_pin)
    }

    pub fn uses_pin(&self) -> bool {
        match &self.protection {
            KeyProtection::Password(_) => false,
            #[cfg(feature = "tss-esapi")]
            KeyProtection::Tpm(protected) => protected.is_pin(),
        }
    }

    #[cfg(feature = "tss-esapi")]
    fn create_tpm_using(
        secret: &str,
        passphrase: &str,
        protect: impl FnOnce(&vault_crypto::VaultKey, &str) -> Result<TpmPassphraseProtectedKey, String>,
    ) -> Result<Self, String> {
        if secret.len() > MAX_SECRET_SIZE {
            return Err("Authenticator secret is too large.".into());
        }

        totp::generate_at(secret, 0)?;

        let vault_key = vault_crypto::generate_key()?;

        let encrypted_secret =
            vault_crypto::encrypt(&vault_key, secret.as_bytes(), SECRET_CONTEXT)?;

        let protected_key = protect(&vault_key, passphrase)?;

        Ok(Self {
            version: VAULT_VERSION,
            protection: KeyProtection::Tpm(protected_key),
            secret: encrypted_secret,
        })
    }

    pub fn create_password(secret: &str, password: &str) -> Result<Self, &'static str> {
        if secret.len() > MAX_SECRET_SIZE {
            return Err("Authenticator secret is too large.");
        }

        totp::generate_at(secret, 0)?;

        let vault_key = vault_crypto::generate_key()?;

        let encrypted_secret =
            vault_crypto::encrypt(&vault_key, secret.as_bytes(), SECRET_CONTEXT)?;

        let protected_key = password_protector::protect(&vault_key, password)?;

        Ok(Self {
            version: VAULT_VERSION,
            protection: KeyProtection::Password(protected_key),
            secret: encrypted_secret,
        })
    }

    fn validate(&self) -> Result<(), &'static str> {
        if self.version != VAULT_VERSION {
            return Err("Unsupported vault version.");
        }

        if self.secret.ciphertext.is_empty() || self.secret.ciphertext.len() > MAX_SECRET_SIZE {
            return Err("Invalid encrypted authenticator secret.");
        }

        Ok(())
    }

    fn decrypt_secret(&self, password: &str) -> Result<Zeroizing<Vec<u8>>, String> {
        self.validate()?;

        let vault_key = match &self.protection {
            KeyProtection::Password(protected_key) => {
                password_protector::unprotect(protected_key, password)?
            }
            #[cfg(feature = "tss-esapi")]
            KeyProtection::Tpm(protected_key) => {
                if protected_key.is_pin() {
                    tpm_protector::unprotect_with_pin(protected_key, password)?
                } else {
                    tpm_protector::unprotect_with_passphrase(protected_key, password)?
                }
            }
        };

        vault_crypto::decrypt(&vault_key, &self.secret, SECRET_CONTEXT).map_err(str::to_owned)
    }

    pub fn generate_otp(&self, password: &str) -> Result<OtpCode, String> {
        let secret = self.decrypt_secret(password)?;

        let secret_text =
            std::str::from_utf8(secret.as_slice()).map_err(|_| "Invalid authenticator secret.")?;

        totp::generate(secret_text).map_err(str::to_owned)
    }

    pub fn save_new(&self, path: &Path) -> Result<(), &'static str> {
        self.validate()?;

        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .ok_or("Invalid vault path.")?;

        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(parent)
            .map_err(|_| "Unable to create vault directory.")?;

        check_directory(parent)?;

        let mut temporary =
            NamedTempFile::new_in(parent).map_err(|_| "Unable to create temporary vault.")?;

        serde_json::to_writer(&mut temporary, self).map_err(|_| "Unable to serialise vault.")?;

        temporary
            .as_file()
            .sync_all()
            .map_err(|_| "Unable to synchronise vault.")?;

        temporary.persist_noclobber(path).map_err(|error| {
            if error.error.kind() == ErrorKind::AlreadyExists {
                "An authenticator vault already exists."
            } else {
                "Unable to save authenticator vault."
            }
        })?;

        File::open(parent)
            .and_then(|directory| directory.sync_all())
            .map_err(|_| "Vault created, but directory synchronisation failed.")?;

        Ok(())
    }

    pub fn load(path: &Path) -> Result<Self, &'static str> {
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .ok_or("Invalid vault path.")?;

        check_directory(parent)?;

        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)
            .map_err(|_| "Unable to open authenticator vault.")?;

        let metadata = file
            .metadata()
            .map_err(|_| "Unable to inspect vault file.")?;

        if !metadata.is_file() || metadata.permissions().mode() & 0o077 != 0 {
            return Err("Vault file permissions are unsafe.");
        }

        if metadata.len() > MAX_VAULT_SIZE {
            return Err("Vault file is too large.");
        }

        let mut data = Vec::new();

        file.take(MAX_VAULT_SIZE + 1)
            .read_to_end(&mut data)
            .map_err(|_| "Unable to read vault file.")?;

        if data.len() as u64 > MAX_VAULT_SIZE {
            return Err("Vault file is too large.");
        }

        let vault: Self =
            serde_json::from_slice(&data).map_err(|_| "Invalid vault file format.")?;

        vault.validate()?;

        Ok(vault)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_SECRET: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

    const TEST_PASSWORD: &str = "synthetic test passphrase";

    #[test]
    fn vault_round_trip() {
        let directory = tempfile::tempdir().unwrap();

        let path = directory.path().join("vault").join("vault.json");

        let vault = AuthenticatorVault::create_password(TEST_SECRET, TEST_PASSWORD).unwrap();

        vault.save_new(&path).unwrap();

        let stored = fs::read_to_string(&path).unwrap();

        assert!(!stored.contains(TEST_SECRET));
        assert!(!stored.contains(TEST_PASSWORD));

        let loaded = AuthenticatorVault::load(&path).unwrap();

        let recovered = loaded.decrypt_secret(TEST_PASSWORD).unwrap();

        assert_eq!(recovered.as_slice(), TEST_SECRET.as_bytes());

        let otp = loaded.generate_otp(TEST_PASSWORD).unwrap();

        assert_eq!(otp.code.len(), 6);

        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );

        assert_eq!(
            fs::metadata(path.parent().unwrap())
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
    }

    #[test]
    fn refuses_to_overwrite_existing_vault() {
        let directory = tempfile::tempdir().unwrap();

        let path = directory.path().join("vault").join("vault.json");

        let vault = AuthenticatorVault::create_password(TEST_SECRET, TEST_PASSWORD).unwrap();

        vault.save_new(&path).unwrap();

        let original = fs::read(&path).unwrap();

        assert!(vault.save_new(&path).is_err());

        assert_eq!(fs::read(&path).unwrap(), original);
    }

    #[test]
    fn can_reset_vault_without_credential_and_create_again() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("vault").join("vault.json");
        let vault = AuthenticatorVault::create_password(TEST_SECRET, TEST_PASSWORD).unwrap();
        vault.save_new(&path).unwrap();

        let loaded = AuthenticatorVault::load(&path).unwrap();
        assert!(loaded.unlock("incorrect password").is_err());

        AuthenticatorVault::delete_saved(&path).unwrap();
        assert!(!path.exists());

        vault.save_new(&path).unwrap();
        assert!(AuthenticatorVault::load(&path).is_ok());
    }

    #[test]
    fn can_reset_corrupted_vault() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("vault").join("vault.json");
        let vault = AuthenticatorVault::create_password(TEST_SECRET, TEST_PASSWORD).unwrap();
        vault.save_new(&path).unwrap();

        fs::write(&path, b"invalid vault data").unwrap();
        assert!(AuthenticatorVault::load(&path).is_err());

        AuthenticatorVault::delete_saved(&path).unwrap();
        assert!(!path.exists());
    }

    #[test]
    fn reset_refuses_symlink() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("vault").join("vault.json");
        let vault = AuthenticatorVault::create_password(TEST_SECRET, TEST_PASSWORD).unwrap();
        vault.save_new(&path).unwrap();

        let target = path.with_file_name("other.json");
        fs::rename(&path, &target).unwrap();
        std::os::unix::fs::symlink(&target, &path).unwrap();

        assert!(AuthenticatorVault::delete_saved(&path).is_err());
        assert!(target.exists());
    }

    #[test]
    fn rejects_invalid_vault_version() {
        let mut vault = AuthenticatorVault::create_password(TEST_SECRET, TEST_PASSWORD).unwrap();

        vault.version = 999;

        assert!(vault.validate().is_err());
    }

    #[test]
    fn rejects_invalid_secret() {
        assert!(AuthenticatorVault::create_password("INVALID!SECRET", TEST_PASSWORD,).is_err());
    }
}

#[cfg(all(test, feature = "tss-esapi"))]
mod tpm_tests {
    use super::*;
    use tss_esapi::tcti_ldr::TctiNameConf;

    const TEST_SECRET: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

    const TEST_PASSWORD: &str = "synthetic vault test passphrase";

    fn emulator() -> TctiNameConf {
        "swtpm:host=127.0.0.1,port=23210".parse().unwrap()
    }

    #[test]
    #[ignore = "Requires the isolated software TPM"]
    fn tpm_vault_round_trip() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("vault").join("vault.json");

        let vault =
            AuthenticatorVault::create_tpm_using(TEST_SECRET, TEST_PASSWORD, |key, password| {
                tpm_protector::protect_passphrase_at(emulator(), key, password)
            })
            .unwrap();

        assert_eq!(vault.protection_mode(), VaultProtectionMode::Tpm);

        vault.save_new(&path).unwrap();

        let stored = fs::read_to_string(&path).unwrap();

        assert!(!stored.contains(TEST_SECRET));
        assert!(!stored.contains(TEST_PASSWORD));

        let loaded = AuthenticatorVault::load(&path).unwrap();

        assert_eq!(loaded.protection_mode(), VaultProtectionMode::Tpm);

        let KeyProtection::Tpm(protected) = &loaded.protection else {
            panic!("Expected TPM protection.");
        };

        let recovered_key =
            tpm_protector::unprotect_passphrase_at(emulator(), protected, TEST_PASSWORD).unwrap();

        let secret = vault_crypto::decrypt(&recovered_key, &loaded.secret, SECRET_CONTEXT).unwrap();

        assert_eq!(secret.as_slice(), TEST_SECRET.as_bytes());

        let secret_text = std::str::from_utf8(secret.as_slice()).unwrap();

        let otp = totp::generate_at(secret_text, 59).unwrap();

        assert_eq!(otp.code, "287082");

        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );

        println!("TPM vault successfully saved, loaded and decrypted.");
        println!("OTP generation verified.");
    }
}
