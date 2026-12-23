use aes_gcm::{
    Aes256Gcm,
    aead::{AeadInPlace, KeyInit},
};
use zeroize::Zeroizing;

pub const KEY_SIZE: usize = 32;
pub const NONCE_SIZE: usize = 12;
pub const TAG_SIZE: usize = 16;

pub type VaultKey = Zeroizing<[u8; KEY_SIZE]>;

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EncryptedPayload {
    pub nonce: [u8; NONCE_SIZE],
    pub ciphertext: Vec<u8>,
    pub tag: [u8; TAG_SIZE],
}

pub fn generate_key() -> Result<VaultKey, &'static str> {
    let mut key = Zeroizing::new([0u8; KEY_SIZE]);

    getrandom::fill(&mut key[..]).map_err(|_| "Unable to generate vault key.")?;

    Ok(key)
}

pub fn encrypt(
    key: &[u8; KEY_SIZE],
    plaintext: &[u8],
    associated_data: &[u8],
) -> Result<EncryptedPayload, &'static str> {
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| "Invalid vault key.")?;

    let mut nonce = [0u8; NONCE_SIZE];

    getrandom::fill(&mut nonce).map_err(|_| "Unable to generate nonce.")?;

    let mut buffer = Zeroizing::new(plaintext.to_vec());

    let tag = cipher
        .encrypt_in_place_detached(&nonce.into(), associated_data, buffer.as_mut_slice())
        .map_err(|_| "Vault encryption failed.")?;

    let mut tag_bytes = [0u8; TAG_SIZE];
    tag_bytes.copy_from_slice(&tag);

    Ok(EncryptedPayload {
        nonce,
        ciphertext: buffer.to_vec(),
        tag: tag_bytes,
    })
}

pub fn decrypt(
    key: &[u8; KEY_SIZE],
    payload: &EncryptedPayload,
    associated_data: &[u8],
) -> Result<Zeroizing<Vec<u8>>, &'static str> {
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| "Invalid vault key.")?;

    let mut buffer = Zeroizing::new(payload.ciphertext.clone());

    cipher
        .decrypt_in_place_detached(
            &payload.nonce.into(),
            associated_data,
            buffer.as_mut_slice(),
            &payload.tag.into(),
        )
        .map_err(|_| "Vault authentication or decryption failed.")?;

    Ok(buffer)
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_DATA: &[u8] = b"test-authenticator-secret";
    const TEST_CONTEXT: &[u8] = b"xiv-auth-test-vault";

    #[test]
    fn encryption_round_trip() {
        let key = generate_key().unwrap();

        let encrypted = encrypt(&key, TEST_DATA, TEST_CONTEXT).unwrap();

        assert_ne!(encrypted.ciphertext, TEST_DATA);

        let decrypted = decrypt(&key, &encrypted, TEST_CONTEXT).unwrap();

        assert_eq!(decrypted.as_slice(), TEST_DATA);
    }

    #[test]
    fn rejects_wrong_key() {
        let key = generate_key().unwrap();
        let wrong_key = generate_key().unwrap();

        let encrypted = encrypt(&key, TEST_DATA, TEST_CONTEXT).unwrap();

        assert!(decrypt(&wrong_key, &encrypted, TEST_CONTEXT).is_err());
    }

    #[test]
    fn rejects_modified_ciphertext() {
        let key = generate_key().unwrap();

        let mut encrypted = encrypt(&key, TEST_DATA, TEST_CONTEXT).unwrap();

        encrypted.ciphertext[0] ^= 1;

        assert!(decrypt(&key, &encrypted, TEST_CONTEXT).is_err());
    }

    #[test]
    fn rejects_modified_tag() {
        let key = generate_key().unwrap();

        let mut encrypted = encrypt(&key, TEST_DATA, TEST_CONTEXT).unwrap();

        encrypted.tag[0] ^= 1;

        assert!(decrypt(&key, &encrypted, TEST_CONTEXT).is_err());
    }

    #[test]
    fn rejects_modified_nonce() {
        let key = generate_key().unwrap();

        let mut encrypted = encrypt(&key, TEST_DATA, TEST_CONTEXT).unwrap();

        encrypted.nonce[0] ^= 1;

        assert!(decrypt(&key, &encrypted, TEST_CONTEXT).is_err());
    }

    #[test]
    fn rejects_wrong_context() {
        let key = generate_key().unwrap();

        let encrypted = encrypt(&key, TEST_DATA, TEST_CONTEXT).unwrap();

        assert!(decrypt(&key, &encrypted, b"wrong-context").is_err());
    }

    #[test]
    fn generates_fresh_nonces() {
        let key = generate_key().unwrap();

        let first = encrypt(&key, TEST_DATA, TEST_CONTEXT).unwrap();

        let second = encrypt(&key, TEST_DATA, TEST_CONTEXT).unwrap();

        assert_ne!(first.nonce, second.nonce);
        assert_ne!(first.ciphertext, second.ciphertext);
    }
}
