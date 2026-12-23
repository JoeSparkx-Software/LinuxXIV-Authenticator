use base64::{
    Engine,
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD},
};
use prost::Message;
use totp_rs::Secret;
use url::Url;
use zeroize::{Zeroize, Zeroizing};

use crate::{otp_import::ImportedAccount, totp};

const MAX_URI_LENGTH: usize = 16_384;

#[derive(Clone, PartialEq, Message)]
struct MigrationPayload {
    #[prost(message, repeated, tag = "1")]
    entries: Vec<MigrationEntry>,

    #[prost(int32, tag = "2")]
    version: i32,

    #[prost(int32, tag = "3")]
    batch_size: i32,

    #[prost(int32, tag = "4")]
    batch_index: i32,

    #[prost(int32, tag = "5")]
    batch_id: i32,
}

#[derive(Clone, PartialEq, Message)]
struct MigrationEntry {
    #[prost(bytes = "vec", tag = "1")]
    secret: Vec<u8>,

    #[prost(string, tag = "2")]
    name: String,

    #[prost(string, tag = "3")]
    issuer: String,

    #[prost(int32, tag = "4")]
    algorithm: i32,

    #[prost(int32, tag = "5")]
    digits: i32,

    #[prost(int32, tag = "6")]
    otp_type: i32,

    #[prost(int64, tag = "7")]
    counter: i64,
}

impl Drop for MigrationEntry {
    fn drop(&mut self) {
        self.secret.zeroize();
    }
}

pub fn import_migration(input: &str) -> Result<Vec<ImportedAccount>, &'static str> {
    if input.len() > MAX_URI_LENGTH {
        return Err("Migration URI is too large.");
    }

    let uri = Url::parse(input).map_err(|_| "Invalid Google Authenticator URI.")?;

    if uri.scheme() != "otpauth-migration"
        || uri.host_str() != Some("offline")
        || !uri.username().is_empty()
        || uri.password().is_some()
        || uri.port().is_some()
        || uri.fragment().is_some()
    {
        return Err("Unsupported migration URI.");
    }

    let mut parameters = uri.query_pairs().filter(|(key, _)| key == "data");

    let (_, data) = parameters.next().ok_or("Migration data is missing.")?;

    if parameters.next().is_some() {
        return Err("Duplicate migration data.");
    }

    let encoded = Zeroizing::new(data.replace(' ', "+"));

    let decoded = Zeroizing::new(
        STANDARD
            .decode(encoded.as_bytes())
            .or_else(|_| STANDARD_NO_PAD.decode(encoded.as_bytes()))
            .map_err(|_| "Invalid migration Base64 data.")?,
    );

    let payload =
        MigrationPayload::decode(decoded.as_slice()).map_err(|_| "Invalid migration payload.")?;

    if !matches!(payload.version, 1 | 2) {
        return Err("Unsupported migration version.");
    }

    let mut accounts = Vec::new();

    for entry in payload.entries {
        // SHA-1, six digits, TOTP only.
        if entry.algorithm != 1 || entry.digits != 1 || entry.otp_type != 2 {
            continue;
        }

        let secret = Zeroizing::new(Secret::from(entry.secret.as_slice()).to_base32());

        if totp::generate_at(secret.as_str(), 0).is_err() {
            continue;
        }

        let name = if entry.name.trim().is_empty() {
            "Unnamed account".to_owned()
        } else {
            entry.name.clone()
        };

        accounts.push(ImportedAccount {
            name,
            issuer: entry.issuer.clone(),
            secret,
        });
    }

    if accounts.is_empty() {
        return Err("No compatible TOTP accounts found.");
    }

    Ok(accounts)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode_payload(entries: Vec<MigrationEntry>) -> String {
        let payload = MigrationPayload {
            entries,
            version: 1,
            batch_size: 1,
            batch_index: 0,
            batch_id: 1,
        };

        let encoded = STANDARD.encode(payload.encode_to_vec());

        let mut uri = Url::parse("otpauth-migration://offline").unwrap();

        uri.query_pairs_mut().append_pair("data", &encoded);

        uri.to_string()
    }

    fn test_entry(name: &str) -> MigrationEntry {
        MigrationEntry {
            secret: b"12345678901234567890".to_vec(),
            name: name.to_owned(),
            issuer: "Square Enix".to_owned(),
            algorithm: 1,
            digits: 1,
            otp_type: 2,
            counter: 0,
        }
    }

    #[test]
    fn imports_google_authenticator_account() {
        let uri = encode_payload(vec![test_entry("Square Enix ID")]);

        let accounts = import_migration(&uri).unwrap();

        assert_eq!(accounts.len(), 1);
        assert_eq!(accounts[0].name, "Square Enix ID");

        let code = totp::generate_at(accounts[0].secret.as_str(), 59).unwrap();

        assert_eq!(code.code, "287082");
    }

    #[test]
    fn imports_multiple_accounts() {
        let uri = encode_payload(vec![test_entry("Account One"), test_entry("Account Two")]);

        assert_eq!(import_migration(&uri).unwrap().len(), 2);
    }

    #[test]
    fn skips_incompatible_accounts() {
        let mut hotp = test_entry("HOTP account");
        hotp.otp_type = 1;

        let uri = encode_payload(vec![hotp, test_entry("Square Enix ID")]);

        let accounts = import_migration(&uri).unwrap();

        assert_eq!(accounts.len(), 1);
        assert_eq!(accounts[0].name, "Square Enix ID");
    }

    #[test]
    fn rejects_incompatible_export() {
        let mut entry = test_entry("Eight digit account");
        entry.digits = 2;

        let uri = encode_payload(vec![entry]);

        assert!(import_migration(&uri).is_err());
    }

    #[test]
    fn rejects_invalid_migration_data() {
        assert!(import_migration("otpauth-migration://offline?data=INVALID!").is_err());
    }
}
