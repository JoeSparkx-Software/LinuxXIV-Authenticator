use std::time::{SystemTime, UNIX_EPOCH};
use totp_rs::{Algorithm, Builder, Secret};
use zeroize::Zeroizing;

pub const OTP_DIGITS: u8 = 6;
pub const OTP_PERIOD: u64 = 30;

pub struct OtpCode {
    pub code: String,
    pub remaining_seconds: u64,
}

pub fn generate(base32_secret: &str) -> Result<OtpCode, &'static str> {
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| "Invalid system clock.")?
        .as_secs();

    generate_at(base32_secret, timestamp)
}

pub fn generate_at(base32_secret: &str, timestamp: u64) -> Result<OtpCode, &'static str> {
    let mut normalized = Zeroizing::new(String::with_capacity(base32_secret.len()));

    normalized.extend(
        base32_secret
            .chars()
            .filter(|c| !c.is_ascii_whitespace())
            .map(|c| c.to_ascii_uppercase()),
    );

    let secret =
        Secret::try_from_base32(normalized.as_str()).map_err(|_| "Invalid Base32 secret.")?;

    let totp = Builder::new()
        .with_algorithm(Algorithm::SHA1)
        .with_digits(OTP_DIGITS)
        .with_step_duration(OTP_PERIOD)
        .with_secret(secret)
        .build()
        .map_err(|_| "Invalid TOTP configuration or secret.")?;

    Ok(OtpCode {
        code: totp.generate(timestamp).to_string(),
        remaining_seconds: OTP_PERIOD - (timestamp % OTP_PERIOD),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_SECRET: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

    #[test]
    fn rfc6238_test_vectors() {
        let vectors = [
            (59, "287082"),
            (1_111_111_109, "081804"),
            (1_111_111_111, "050471"),
            (1_234_567_890, "005924"),
            (2_000_000_000, "279037"),
            (20_000_000_000, "353130"),
        ];

        for (timestamp, expected) in vectors {
            let result = generate_at(TEST_SECRET, timestamp).unwrap();
            assert_eq!(result.code, expected);
        }
    }

    #[test]
    fn countdown_is_correct() {
        assert_eq!(generate_at(TEST_SECRET, 59).unwrap().remaining_seconds, 1);

        assert_eq!(generate_at(TEST_SECRET, 60).unwrap().remaining_seconds, 30);
    }

    #[test]
    fn rejects_invalid_secret() {
        assert!(generate_at("INVALID!SECRET", 59).is_err());
        assert!(generate_at("", 59).is_err());
    }

    #[test]
    fn accepts_lowercase_and_spaces() {
        let secret = "gezdgnbv gy3tqojq gezdgnbv gy3tqojq";

        assert_eq!(generate_at(secret, 59).unwrap().code, "287082");
    }

    #[test]
    fn generates_current_code() {
        let result = generate(TEST_SECRET).unwrap();

        assert_eq!(result.code.len(), 6);
        assert!(result.code.bytes().all(|c| c.is_ascii_digit()));
        assert!((1..=30).contains(&result.remaining_seconds));
    }
}
