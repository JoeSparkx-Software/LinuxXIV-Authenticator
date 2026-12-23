use std::collections::HashSet;

use percent_encoding::percent_decode_str;
use url::Url;
use zeroize::Zeroizing;

use crate::totp;

const MAX_URI_LENGTH: usize = 16_384;

pub struct ImportedAccount {
    pub name: String,
    pub issuer: String,
    pub secret: Zeroizing<String>,
}

impl ImportedAccount {
    pub fn display_name(&self) -> String {
        if self.issuer.is_empty() {
            self.name.clone()
        } else {
            format!("{} — {}", self.issuer, self.name)
        }
    }
}

pub fn import_uri(input: &str) -> Result<ImportedAccount, &'static str> {
    if input.len() > MAX_URI_LENGTH {
        return Err("Authenticator URI is too large.");
    }

    let uri = Url::parse(input).map_err(|_| "Invalid authenticator URI.")?;

    if uri.scheme() != "otpauth"
        || uri.host_str() != Some("totp")
        || !uri.username().is_empty()
        || uri.password().is_some()
        || uri.port().is_some()
        || uri.fragment().is_some()
    {
        return Err("Unsupported authenticator URI.");
    }

    let label = percent_decode_str(uri.path().trim_start_matches('/'))
        .decode_utf8()
        .map_err(|_| "Invalid authenticator account name.")?;

    let mut secret = None;
    let mut issuer = String::new();
    let mut seen = HashSet::new();

    for (key, value) in uri.query_pairs() {
        if !seen.insert(key.to_string()) {
            return Err("Duplicate authenticator parameter.");
        }

        match key.as_ref() {
            "secret" => {
                secret = Some(Zeroizing::new(value.into_owned()));
            }
            "issuer" => issuer = value.into_owned(),

            "algorithm" if !value.eq_ignore_ascii_case("SHA1") => {
                return Err("Unsupported OTP algorithm.");
            }

            "digits" if value != "6" => {
                return Err("Unsupported OTP digit count.");
            }

            "period" if value != "30" => {
                return Err("Unsupported OTP period.");
            }

            _ => {}
        }
    }

    let secret = secret.ok_or("Authenticator URI contains no secret.")?;

    totp::generate_at(secret.as_str(), 0)?;

    let (name, label_issuer) = match label.split_once(':') {
        Some((prefix, name)) => (name.trim().to_owned(), prefix.trim().to_owned()),
        None => (label.trim().to_owned(), String::new()),
    };

    if issuer.is_empty() {
        issuer = label_issuer;
    } else if !label_issuer.is_empty() && issuer != label_issuer {
        return Err("Authenticator issuer information does not match.");
    }

    if name.is_empty() {
        return Err("Authenticator account name is missing.");
    }

    Ok(ImportedAccount {
        name,
        issuer,
        secret,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_SECRET: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

    #[test]
    fn imports_square_enix_account() {
        let uri = format!("otpauth://totp/Square%20Enix%20ID?secret={TEST_SECRET}");

        let account = import_uri(&uri).unwrap();

        assert_eq!(account.name, "Square Enix ID");
        assert_eq!(account.secret.as_str(), TEST_SECRET);

        let otp = totp::generate_at(account.secret.as_str(), 59).unwrap();

        assert_eq!(otp.code, "287082");
    }

    #[test]
    fn imports_issuer_and_account_name() {
        let uri = format!(
            "otpauth://totp/Square%20Enix:TestUser?secret={TEST_SECRET}&issuer=Square%20Enix"
        );

        let account = import_uri(&uri).unwrap();

        assert_eq!(account.name, "TestUser");
        assert_eq!(account.issuer, "Square Enix");
        assert_eq!(account.display_name(), "Square Enix — TestUser");
    }

    #[test]
    fn rejects_unsupported_parameters() {
        for parameter in [
            "algorithm=SHA256",
            "algorithm=SHA512",
            "digits=8",
            "period=60",
        ] {
            let uri = format!("otpauth://totp/Test?secret={TEST_SECRET}&{parameter}");

            assert!(import_uri(&uri).is_err());
        }
    }

    #[test]
    fn rejects_hotp() {
        let uri = format!("otpauth://hotp/Test?secret={TEST_SECRET}&counter=1");

        assert!(import_uri(&uri).is_err());
    }

    #[test]
    fn rejects_invalid_secret() {
        assert!(import_uri("otpauth://totp/Test?secret=INVALID!").is_err());
    }

    #[test]
    fn rejects_duplicate_secret() {
        let uri = format!("otpauth://totp/Test?secret={TEST_SECRET}&secret={TEST_SECRET}");

        assert!(import_uri(&uri).is_err());
    }

    #[test]
    fn rejects_unrelated_urls() {
        assert!(import_uri("https://example.com").is_err());
    }

    #[test]
    fn rejects_missing_secret() {
        assert!(import_uri("otpauth://totp/Test").is_err());
    }
}
