use argon2::{Algorithm, Argon2, Params, Version};
use zeroize::Zeroizing;

use crate::vault_crypto::{self, EncryptedPayload, KEY_SIZE, VaultKey};

pub const PROTECTION_VERSION: u8 = 1;
pub const SALT_SIZE: usize = 16;

const MEMORY_COST: u32 = 65_536;
const TIME_COST: u32 = 3;
const PARALLELISM: u32 = 4;

const KEY_CONTEXT: &[u8] = b"xiv-auth:password:key-wrap:v1";

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PasswordProtectedKey {
    pub version: u8,
    pub salt: [u8; SALT_SIZE],
    pub wrapped_key: EncryptedPayload,
}

fn derive_key(password: &str, salt: &[u8; SALT_SIZE]) -> Result<VaultKey, &'static str> {
    if password.is_empty() {
        return Err("Password cannot be empty.");
    }

    let params = Params::new(MEMORY_COST, TIME_COST, PARALLELISM, Some(KEY_SIZE))
        .map_err(|_| "Invalid Argon2id parameters.")?;

    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);

    let mut key = Zeroizing::new([0u8; KEY_SIZE]);

    argon2
        .hash_password_into(password.as_bytes(), salt, &mut key[..])
        .map_err(|_| "Password key derivation failed.")?;

    Ok(key)
}

pub fn protect(
    vault_key: &[u8; KEY_SIZE],
    password: &str,
) -> Result<PasswordProtectedKey, &'static str> {
    if password.chars().count() < 12 || password.trim().is_empty() {
        return Err("Use a passphrase of at least 12 characters.");
    }

    let mut salt = [0u8; SALT_SIZE];

    getrandom::fill(&mut salt).map_err(|_| "Unable to generate password salt.")?;

    let wrapping_key = derive_key(password, &salt)?;

    let wrapped_key = vault_crypto::encrypt(&wrapping_key, vault_key, KEY_CONTEXT)?;

    Ok(PasswordProtectedKey {
        version: PROTECTION_VERSION,
        salt,
        wrapped_key,
    })
}

pub fn unprotect(
    protected_key: &PasswordProtectedKey,
    password: &str,
) -> Result<VaultKey, &'static str> {
    if protected_key.version != PROTECTION_VERSION {
        return Err("Unsupported password protection version.");
    }

    if protected_key.wrapped_key.ciphertext.len() != KEY_SIZE {
        return Err("Invalid wrapped vault key.");
    }

    let wrapping_key = derive_key(password, &protected_key.salt)?;

    let decrypted = vault_crypto::decrypt(&wrapping_key, &protected_key.wrapped_key, KEY_CONTEXT)
        .map_err(|_| "Incorrect password or damaged vault key.")?;

    let mut vault_key = Zeroizing::new([0u8; KEY_SIZE]);
    vault_key.copy_from_slice(decrypted.as_slice());

    Ok(vault_key)
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_PASSWORD: &str = "synthetic test passphrase";

    #[test]
    fn password_round_trip() {
        let original = vault_crypto::generate_key().unwrap();

        let protected = protect(&original, TEST_PASSWORD).unwrap();

        let recovered = unprotect(&protected, TEST_PASSWORD).unwrap();

        assert_eq!(&original[..], &recovered[..]);
    }

    #[test]
    fn rejects_wrong_password() {
        let key = vault_crypto::generate_key().unwrap();

        let protected = protect(&key, TEST_PASSWORD).unwrap();

        assert!(unprotect(&protected, "incorrect password").is_err());
    }

    #[test]
    fn rejects_modified_salt() {
        let key = vault_crypto::generate_key().unwrap();

        let mut protected = protect(&key, TEST_PASSWORD).unwrap();

        protected.salt[0] ^= 1;

        assert!(unprotect(&protected, TEST_PASSWORD).is_err());
    }

    #[test]
    fn rejects_unknown_version() {
        let key = vault_crypto::generate_key().unwrap();

        let mut protected = protect(&key, TEST_PASSWORD).unwrap();

        protected.version = 255;

        assert!(unprotect(&protected, TEST_PASSWORD).is_err());
    }

    #[test]
    fn rejects_weak_password_length() {
        let key = vault_crypto::generate_key().unwrap();

        assert!(protect(&key, "").is_err());
        assert!(protect(&key, "123456").is_err());
    }

    #[test]
    fn generates_unique_salts() {
        let key = vault_crypto::generate_key().unwrap();

        let first = protect(&key, TEST_PASSWORD).unwrap();

        let second = protect(&key, TEST_PASSWORD).unwrap();

        assert_ne!(first.salt, second.salt);
    }
}
