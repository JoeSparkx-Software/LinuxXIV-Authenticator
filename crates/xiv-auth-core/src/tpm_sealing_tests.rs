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
    utils::create_restricted_decryption_rsa_public,
};
use zeroize::Zeroizing;

const TEST_AUTH: &[u8] = b"test-only-authorization";

fn connect() -> Context {
    let tcti = "swtpm:host=127.0.0.1,port=23210"
        .parse::<TctiNameConf>()
        .unwrap();

    Context::new(tcti).unwrap()
}

fn create_parent(context: &mut Context) -> KeyHandle {
    let template = create_restricted_decryption_rsa_public(
        SymmetricDefinitionObject::AES_256_CFB,
        RsaKeyBits::Rsa2048,
        RsaExponent::default(),
    )
    .unwrap();

    context
        .execute_with_nullauth_session(|ctx| {
            ctx.create_primary(Hierarchy::Owner, template, None, None, None, None)
        })
        .unwrap()
        .key_handle
}

fn encrypted_session(
    context: &mut Context,
    parent: KeyHandle,
    decrypt: bool,
    encrypt: bool,
) -> AuthSession {
    let session = context
        .start_auth_session(
            Some(parent),
            None,
            None,
            SessionType::Hmac,
            SymmetricDefinition::AES_128_CFB,
            HashingAlgorithm::Sha256,
        )
        .unwrap()
        .unwrap();

    let (attributes, mask) = SessionAttributesBuilder::new()
        .with_decrypt(decrypt)
        .with_encrypt(encrypt)
        .build();

    context
        .tr_sess_set_attributes(session, attributes, mask)
        .unwrap();

    session
}

fn sealed_object_template() -> Public {
    let attributes = ObjectAttributesBuilder::new()
        .with_fixed_tpm(true)
        .with_fixed_parent(true)
        .with_user_with_auth(true)
        .with_sensitive_data_origin(false)
        .with_no_da(false)
        .build()
        .unwrap();

    PublicBuilder::new()
        .with_public_algorithm(PublicAlgorithm::KeyedHash)
        .with_name_hashing_algorithm(HashingAlgorithm::Sha256)
        .with_object_attributes(attributes)
        .with_keyed_hash_parameters(PublicKeyedHashParameters::new(KeyedHashScheme::Null))
        .with_keyed_hash_unique_identifier(Digest::default())
        .build()
        .unwrap()
}

fn seal(key: &[u8]) -> (Public, Private) {
    let mut context = connect();
    let parent = create_parent(&mut context);

    let session = encrypted_session(&mut context, parent, true, true);

    let auth = Auth::try_from(TEST_AUTH.to_vec()).unwrap();
    let data = SensitiveData::try_from(key.to_vec()).unwrap();

    let sealed = context
        .execute_with_session(Some(session), |ctx| {
            ctx.create(
                parent,
                sealed_object_template(),
                Some(auth),
                Some(data),
                None,
                None,
            )
        })
        .unwrap();

    context
        .flush_context(SessionHandle::from(session).into())
        .unwrap();

    context.flush_context(parent.into()).unwrap();

    (sealed.out_public, sealed.out_private)
}

fn unseal(
    public: Public,
    private: Private,
    authorization: &[u8],
) -> tss_esapi::Result<SensitiveData> {
    let mut context = connect();
    let parent = create_parent(&mut context);

    let session = encrypted_session(&mut context, parent, false, false);

    let object = context
        .execute_with_session(Some(session), |ctx| ctx.load(parent, private, public))
        .unwrap();

    context
        .flush_context(SessionHandle::from(session).into())
        .unwrap();

    context
        .tr_set_auth(
            object.into(),
            Auth::try_from(authorization.to_vec()).unwrap(),
        )
        .unwrap();

    let session = encrypted_session(&mut context, parent, false, true);

    let result = context.execute_with_session(Some(session), |ctx| ctx.unseal(object.into()));

    context
        .flush_context(SessionHandle::from(session).into())
        .unwrap();

    context.flush_context(object.into()).unwrap();
    context.flush_context(parent.into()).unwrap();

    result
}

#[test]
#[ignore = "Requires the isolated software TPM"]
fn authenticated_sealing_round_trip() {
    let mut key = Zeroizing::new([0u8; 32]);
    getrandom::fill(&mut key[..]).unwrap();

    let (public, private) = seal(&key[..]);

    let recovered = unseal(public.clone(), private.clone(), TEST_AUTH).unwrap();

    assert_eq!(recovered.value(), &key[..]);

    println!("AES vault key successfully sealed and recovered.");

    assert!(unseal(public.clone(), private.clone(), b"incorrect-authorization",).is_err());

    println!("Incorrect authorization rejected.");

    let recovered = unseal(public, private, TEST_AUTH).unwrap();

    assert_eq!(recovered.value(), &key[..]);

    println!("Correct authorization still works.");
}
