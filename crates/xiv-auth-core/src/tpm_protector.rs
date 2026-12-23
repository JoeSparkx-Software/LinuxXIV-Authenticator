use serde::{Deserialize, Serialize};
use tss_esapi::{
    Context,
    attributes::{ObjectAttributesBuilder, SessionAttributesBuilder},
    constants::SessionType,
    handles::{KeyHandle, SessionHandle},
    interface_types::{
        algorithm::{HashingAlgorithm, PublicAlgorithm},
        key_bits::RsaKeyBits,
        resource_handles::Hierarchy,
        session_handles::AuthSession,
    },
    structures::{
        Auth, Digest, KeyedHashScheme, Private, Public, PublicBuilder, PublicKeyedHashParameters,
        RsaExponent, SensitiveData, SymmetricDefinition, SymmetricDefinitionObject,
    },
    tcti_ldr::TctiNameConf,
    traits::{Marshall, UnMarshall},
    utils::create_restricted_decryption_rsa_public,
};
use zeroize::Zeroizing;

use crate::vault_crypto::{KEY_SIZE, VaultKey};

const PROTECTION_VERSION: u8 = 1;
const HARDWARE_TCTI: &str = "device:/dev/tpmrm0";

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TpmProtectedKey {
    pub version: u8,
    pub public_blob: Vec<u8>,
    pub private_blob: Vec<u8>,
}

fn create_parent(context: &mut Context) -> tss_esapi::Result<KeyHandle> {
    let template = create_restricted_decryption_rsa_public(
        SymmetricDefinitionObject::AES_256_CFB,
        RsaKeyBits::Rsa2048,
        RsaExponent::default(),
    )?;

    let parent = context.execute_with_nullauth_session(|ctx| {
        ctx.create_primary(Hierarchy::Owner, template, None, None, None, None)
    })?;

    Ok(parent.key_handle)
}

fn encrypted_session(
    context: &mut Context,
    parent: KeyHandle,
    decrypt: bool,
    encrypt: bool,
) -> tss_esapi::Result<AuthSession> {
    let session = context
        .start_auth_session(
            Some(parent),
            None,
            None,
            SessionType::Hmac,
            SymmetricDefinition::AES_128_CFB,
            HashingAlgorithm::Sha256,
        )?
        .ok_or(tss_esapi::Error::WrapperError(
            tss_esapi::WrapperErrorKind::WrongValueFromTpm,
        ))?;

    let (attributes, mask) = SessionAttributesBuilder::new()
        .with_decrypt(decrypt)
        .with_encrypt(encrypt)
        .build();

    context.tr_sess_set_attributes(session, attributes, mask)?;

    Ok(session)
}

fn sealed_object_template() -> tss_esapi::Result<Public> {
    let attributes = ObjectAttributesBuilder::new()
        .with_fixed_tpm(true)
        .with_fixed_parent(true)
        .with_user_with_auth(true)
        .with_sensitive_data_origin(false)
        .with_no_da(false)
        .build()?;

    PublicBuilder::new()
        .with_public_algorithm(PublicAlgorithm::KeyedHash)
        .with_name_hashing_algorithm(HashingAlgorithm::Sha256)
        .with_object_attributes(attributes)
        .with_keyed_hash_parameters(PublicKeyedHashParameters::new(KeyedHashScheme::Null))
        .with_keyed_hash_unique_identifier(Digest::default())
        .build()
}

fn seal_at(
    tcti: TctiNameConf,
    key: &VaultKey,
    authorization: &[u8; 32],
) -> tss_esapi::Result<TpmProtectedKey> {
    let mut context = Context::new(tcti)?;
    let parent = create_parent(&mut context)?;

    let session = encrypted_session(&mut context, parent, true, true)?;

    let auth = Auth::try_from(authorization.to_vec())?;
    let data = SensitiveData::try_from(key.to_vec())?;
    let template = sealed_object_template()?;

    let result = context.execute_with_session(Some(session), |ctx| {
        ctx.create(parent, template, Some(auth), Some(data), None, None)
    });

    context.flush_context(SessionHandle::from(session).into())?;

    let sealed = result?;

    context.flush_context(parent.into())?;

    Ok(TpmProtectedKey {
        version: PROTECTION_VERSION,
        public_blob: sealed.out_public.marshall()?,
        private_blob: sealed.out_private.value().to_vec(),
    })
}

fn unseal_at(
    tcti: TctiNameConf,
    protected: &TpmProtectedKey,
    authorization: &[u8; 32],
) -> Result<VaultKey, String> {
    if protected.version != PROTECTION_VERSION {
        return Err("Unsupported TPM protection version.".into());
    }

    let recovered = unseal_data(tcti, protected, authorization)
        .map_err(|error| format!("TPM key recovery failed: {error}"))?;

    if recovered.value().len() != KEY_SIZE {
        return Err("Invalid recovered vault key length.".into());
    }

    let mut key = Zeroizing::new([0u8; KEY_SIZE]);
    key.copy_from_slice(recovered.value());

    Ok(key)
}

fn unseal_data(
    tcti: TctiNameConf,
    protected: &TpmProtectedKey,
    authorization: &[u8; 32],
) -> tss_esapi::Result<SensitiveData> {
    let public = Public::unmarshall(&protected.public_blob)?;

    let private = Private::try_from(protected.private_blob.clone())?;

    let mut context = Context::new(tcti)?;
    let parent = create_parent(&mut context)?;

    let session = encrypted_session(&mut context, parent, false, false)?;

    let result =
        context.execute_with_session(Some(session), |ctx| ctx.load(parent, private, public));

    context.flush_context(SessionHandle::from(session).into())?;

    let object = result?;

    context.tr_set_auth(object.into(), Auth::try_from(authorization.to_vec())?)?;

    let session = encrypted_session(&mut context, parent, false, true)?;

    let result = context.execute_with_session(Some(session), |ctx| ctx.unseal(object.into()));

    context.flush_context(SessionHandle::from(session).into())?;

    context.flush_context(object.into())?;
    context.flush_context(parent.into())?;

    result
}

pub fn protect(key: &VaultKey, authorization: &[u8; 32]) -> Result<TpmProtectedKey, String> {
    let tcti = HARDWARE_TCTI
        .parse::<TctiNameConf>()
        .map_err(|error| error.to_string())?;

    seal_at(tcti, key, authorization).map_err(|error| error.to_string())
}

pub fn unprotect(
    protected: &TpmProtectedKey,
    authorization: &[u8; 32],
) -> Result<VaultKey, String> {
    let tcti = HARDWARE_TCTI
        .parse::<TctiNameConf>()
        .map_err(|error| error.to_string())?;

    unseal_at(tcti, protected, authorization)
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_AUTH: [u8; 32] = [42; 32];

    fn emulator() -> TctiNameConf {
        "swtpm:host=127.0.0.1,port=23210".parse().unwrap()
    }

    #[test]
    #[ignore = "Requires the isolated software TPM"]
    fn serialized_vault_key_round_trip() {
        let mut key = Zeroizing::new([0u8; KEY_SIZE]);
        getrandom::fill(&mut key[..]).unwrap();

        let protected = seal_at(emulator(), &key, &TEST_AUTH).unwrap();

        let json = serde_json::to_string(&protected).unwrap();

        let restored: TpmProtectedKey = serde_json::from_str(&json).unwrap();

        let recovered = unseal_at(emulator(), &restored, &TEST_AUTH).unwrap();

        assert_eq!(&key[..], &recovered[..]);
        println!("Serialized TPM vault key recovered.");

        let mut modified = restored.clone();
        modified.private_blob[0] ^= 1;

        assert!(unseal_at(emulator(), &modified, &TEST_AUTH).is_err());

        println!("Modified private blob rejected.");

        let mut modified = restored.clone();
        modified.public_blob.clear();

        assert!(unseal_at(emulator(), &modified, &TEST_AUTH).is_err());

        println!("Malformed public blob rejected.");

        let mut modified = restored.clone();
        modified.version = 255;

        assert!(unseal_at(emulator(), &modified, &TEST_AUTH).is_err());

        println!("Unsupported protection version rejected.");

        assert!(unseal_at(emulator(), &restored, &[99; 32]).is_err());

        println!("Incorrect authorization rejected.");

        let recovered = unseal_at(emulator(), &restored, &TEST_AUTH).unwrap();

        assert_eq!(&key[..], &recovered[..]);

        println!("Original vault key remains recoverable.");
    }
}

const AUTH_SALT_SIZE: usize = 16;
const AUTH_VERSION: u8 = 1;
const AUTH_CONTEXT: &[u8] = b"xiv-auth:tpm-auth:v1";

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TpmPassphraseProtectedKey {
    pub version: u8,
    pub salt: [u8; AUTH_SALT_SIZE],
    pub sealed_key: TpmProtectedKey,
}

fn derive_authorization(
    passphrase: &str,
    salt: &[u8; AUTH_SALT_SIZE],
) -> Result<VaultKey, &'static str> {
    let mut domain_salt = AUTH_CONTEXT.to_vec();
    domain_salt.extend_from_slice(salt);

    crate::password_protector::derive_key(passphrase, &domain_salt)
}

pub(crate) fn protect_passphrase_at(
    tcti: TctiNameConf,
    key: &VaultKey,
    passphrase: &str,
) -> Result<TpmPassphraseProtectedKey, String> {
    if passphrase.chars().count() < 12 || passphrase.trim().is_empty() {
        return Err("Use a passphrase of at least 12 characters.".into());
    }

    let mut salt = [0u8; AUTH_SALT_SIZE];

    getrandom::fill(&mut salt).map_err(|_| "Unable to generate TPM authorization salt.")?;

    let authorization = derive_authorization(passphrase, &salt)?;

    let sealed_key = seal_at(tcti, key, &authorization).map_err(|error| error.to_string())?;

    Ok(TpmPassphraseProtectedKey {
        version: AUTH_VERSION,
        salt,
        sealed_key,
    })
}

pub(crate) fn unprotect_passphrase_at(
    tcti: TctiNameConf,
    protected: &TpmPassphraseProtectedKey,
    passphrase: &str,
) -> Result<VaultKey, String> {
    if protected.version != AUTH_VERSION {
        return Err("Unsupported TPM authorization version.".into());
    }

    let authorization = derive_authorization(passphrase, &protected.salt)?;

    unseal_at(tcti, &protected.sealed_key, &authorization)
}

pub fn protect_with_passphrase(
    key: &VaultKey,
    passphrase: &str,
) -> Result<TpmPassphraseProtectedKey, String> {
    let tcti = HARDWARE_TCTI
        .parse::<TctiNameConf>()
        .map_err(|error| error.to_string())?;

    protect_passphrase_at(tcti, key, passphrase)
}

pub fn unprotect_with_passphrase(
    protected: &TpmPassphraseProtectedKey,
    passphrase: &str,
) -> Result<VaultKey, String> {
    let tcti = HARDWARE_TCTI
        .parse::<TctiNameConf>()
        .map_err(|error| error.to_string())?;

    unprotect_passphrase_at(tcti, protected, passphrase)
}

const PIN_AUTH_VERSION: u8 = 2;
const PIN_AUTH_CONTEXT: &[u8] = b"xiv-auth:tpm-pin:v1";

impl TpmPassphraseProtectedKey {
    pub fn is_pin(&self) -> bool {
        self.version == PIN_AUTH_VERSION
    }
}

fn validate_pin(pin: &str) -> Result<(), &'static str> {
    if !(6..=12).contains(&pin.len()) || !pin.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err("Use a PIN containing 6 to 12 digits.");
    }

    Ok(())
}

fn derive_pin_authorization(
    pin: &str,
    salt: &[u8; AUTH_SALT_SIZE],
) -> Result<VaultKey, &'static str> {
    validate_pin(pin)?;

    let mut domain_salt = PIN_AUTH_CONTEXT.to_vec();
    domain_salt.extend_from_slice(salt);

    crate::password_protector::derive_key(pin, &domain_salt)
}

pub(crate) fn protect_pin_at(
    tcti: TctiNameConf,
    key: &VaultKey,
    pin: &str,
) -> Result<TpmPassphraseProtectedKey, String> {
    validate_pin(pin)?;

    let mut salt = [0u8; AUTH_SALT_SIZE];

    getrandom::fill(&mut salt).map_err(|_| "Unable to generate TPM authorization salt.")?;

    let authorization = derive_pin_authorization(pin, &salt)?;

    let sealed_key = seal_at(tcti, key, &authorization).map_err(|error| error.to_string())?;

    Ok(TpmPassphraseProtectedKey {
        version: PIN_AUTH_VERSION,
        salt,
        sealed_key,
    })
}

pub(crate) fn unprotect_pin_at(
    tcti: TctiNameConf,
    protected: &TpmPassphraseProtectedKey,
    pin: &str,
) -> Result<VaultKey, String> {
    if protected.version != PIN_AUTH_VERSION {
        return Err("Unsupported TPM PIN authorization version.".into());
    }

    let authorization = derive_pin_authorization(pin, &protected.salt)?;

    unseal_at(tcti, &protected.sealed_key, &authorization)
}

pub fn protect_with_pin(key: &VaultKey, pin: &str) -> Result<TpmPassphraseProtectedKey, String> {
    let tcti = HARDWARE_TCTI
        .parse::<TctiNameConf>()
        .map_err(|error| error.to_string())?;

    protect_pin_at(tcti, key, pin)
}

pub fn unprotect_with_pin(
    protected: &TpmPassphraseProtectedKey,
    pin: &str,
) -> Result<VaultKey, String> {
    let tcti = HARDWARE_TCTI
        .parse::<TctiNameConf>()
        .map_err(|error| error.to_string())?;

    unprotect_pin_at(tcti, protected, pin)
}

#[cfg(test)]
mod passphrase_tests {
    use super::*;

    const TEST_PASSWORD: &str = "synthetic TPM test passphrase";

    fn emulator() -> TctiNameConf {
        "swtpm:host=127.0.0.1,port=23210".parse().unwrap()
    }

    #[test]
    fn authorization_derivation_is_consistent() {
        let salt = [1u8; AUTH_SALT_SIZE];

        let first = derive_authorization(TEST_PASSWORD, &salt).unwrap();

        let second = derive_authorization(TEST_PASSWORD, &salt).unwrap();

        assert_eq!(&first[..], &second[..]);
    }

    #[test]
    fn authorization_derivation_uses_salt() {
        let first = derive_authorization(TEST_PASSWORD, &[1u8; AUTH_SALT_SIZE]).unwrap();

        let second = derive_authorization(TEST_PASSWORD, &[2u8; AUTH_SALT_SIZE]).unwrap();

        assert_ne!(&first[..], &second[..]);
    }

    #[test]
    fn rejects_weak_passphrase() {
        let key = Zeroizing::new([42u8; KEY_SIZE]);

        assert!(protect_passphrase_at(emulator(), &key, "123456").is_err());
    }

    #[test]
    #[ignore = "Requires the isolated software TPM"]
    fn passphrase_protected_key_round_trip() {
        let mut key = Zeroizing::new([0u8; KEY_SIZE]);
        getrandom::fill(&mut key[..]).unwrap();

        let protected = protect_passphrase_at(emulator(), &key, TEST_PASSWORD).unwrap();

        let json = serde_json::to_string(&protected).unwrap();

        assert!(!json.contains(TEST_PASSWORD));

        let restored: TpmPassphraseProtectedKey = serde_json::from_str(&json).unwrap();

        let recovered = unprotect_passphrase_at(emulator(), &restored, TEST_PASSWORD).unwrap();

        assert_eq!(&key[..], &recovered[..]);

        assert!(
            unprotect_passphrase_at(emulator(), &restored, "incorrect test passphrase",).is_err()
        );

        let recovered = unprotect_passphrase_at(emulator(), &restored, TEST_PASSWORD).unwrap();

        assert_eq!(&key[..], &recovered[..]);

        println!("TPM passphrase protection verified.");
    }
}

#[cfg(test)]
mod pin_tests {
    use super::*;

    #[test]
    fn validates_pin_format() {
        assert!(validate_pin("482759").is_ok());
        assert!(validate_pin("04827590").is_ok());

        assert!(validate_pin("12345").is_err());
        assert!(validate_pin("1234567890123").is_err());
        assert!(validate_pin("abcdef").is_err());
        assert!(validate_pin("123 456").is_err());
    }

    #[test]
    fn pin_authorization_uses_separate_context() {
        let salt = [42u8; AUTH_SALT_SIZE];
        let pin = "482759";

        let first = derive_pin_authorization(pin, &salt).unwrap();

        let second = derive_pin_authorization(pin, &salt).unwrap();

        assert_eq!(&first[..], &second[..]);

        let different_salt = derive_pin_authorization(pin, &[43u8; AUTH_SALT_SIZE]).unwrap();

        assert_ne!(&first[..], &different_salt[..]);
    }

    #[test]
    #[ignore = "Requires the isolated software TPM"]
    fn pin_protected_key_round_trip() {
        let emulator = || {
            "swtpm:host=127.0.0.1,port=23210"
                .parse::<TctiNameConf>()
                .unwrap()
        };

        let mut key = Zeroizing::new([0u8; KEY_SIZE]);
        getrandom::fill(&mut key[..]).unwrap();

        let pin = "482759";

        let protected = protect_pin_at(emulator(), &key, pin).unwrap();

        assert!(protected.is_pin());

        let json = serde_json::to_string(&protected).unwrap();

        let restored: TpmPassphraseProtectedKey = serde_json::from_str(&json).unwrap();

        let recovered = unprotect_pin_at(emulator(), &restored, pin).unwrap();

        assert_eq!(&key[..], &recovered[..]);

        assert!(unprotect_passphrase_at(emulator(), &restored, pin).is_err());

        assert!(unprotect_pin_at(emulator(), &restored, "482758").is_err());

        println!("TPM PIN protection successfully verified.");
    }
}
