use std::time::Duration;

use aws_lc_rs::constant_time::verify_slices_are_equal;
use aws_lc_rs::hmac;
use kc_model::realm::{OtpAlgorithm, OtpDigits};
use kc_model::{OtpCredential, OtpMode, Secret, Timestamp};
use url::Url;

use crate::encoding::{base32, from_base32};
use crate::error::{CryptoError, CryptoResult};
use crate::random::random_bytes;
use crate::vocabulary::encoding::{FORM_SPACE, PERCENT_ENCODED_SPACE};
use crate::vocabulary::otpauth;

/// RFC 4226 dynamic truncation: the low nibble of the last byte is the offset ...
const OFFSET_MASK: u8 = 0x0f;
/// ... of four bytes read as a 31-bit big-endian number.
const SIGN_BIT_MASK: u8 = 0x7f;
const TRUNCATED_BYTES: usize = 4;
const DECIMAL_BASE: u32 = 10;
const SECRET_BYTES: usize = 20;

/// RFC 4226 HOTP value of `counter`.
pub fn hotp(
    secret: &[u8],
    counter: u64,
    digits: OtpDigits,
    algorithm: OtpAlgorithm,
) -> CryptoResult<String> {
    let tag = hmac::sign(
        &hmac::Key::new(hmac_algorithm(algorithm), secret),
        &counter.to_be_bytes(),
    );
    let bytes = tag.as_ref();
    let truncated = bytes
        .last()
        .map(|last| usize::from(last & OFFSET_MASK))
        .and_then(|offset| bytes.get(offset..offset.checked_add(TRUNCATED_BYTES)?))
        .and_then(|window| <[u8; TRUNCATED_BYTES]>::try_from(window).ok())
        .map(|[first, second, third, fourth]| {
            u32::from_be_bytes([first & SIGN_BIT_MASK, second, third, fourth])
        })
        .ok_or_else(|| CryptoError::internal("the HMAC is shorter than its truncation"))?;
    let width = digits.count();
    Ok(format!(
        "{:0width$}",
        DECIMAL_BASE
            .checked_pow(width)
            .and_then(|modulus| truncated.checked_rem(modulus))
            .unwrap_or(truncated),
        width = width as usize
    ))
}

/// RFC 6238 time step of `now`.
pub fn totp_step(now: Timestamp, period: Duration) -> u64 {
    u64::try_from(now.timestamp())
        .unwrap_or_default()
        .checked_div(period.as_secs().max(1))
        .unwrap_or_default()
}

/// The credential to store after `code` was accepted, or `None` when it is rejected. TOTP codes
/// of already used steps are rejected unless `reusable`; HOTP counters move past the match, and
/// a code that would leave no counter to move to is rejected.
pub fn verify(
    credential: &OtpCredential,
    code: &str,
    now: Timestamp,
    look_ahead: u32,
    reusable: bool,
) -> CryptoResult<Option<OtpCredential>> {
    let secret = from_base32(credential.secret.expose())?;
    let window = u64::from(look_ahead);
    let matches = |counter: u64| {
        hotp(&secret, counter, credential.digits, credential.algorithm).is_ok_and(|expected| {
            verify_slices_are_equal(expected.as_bytes(), code.as_bytes()).is_ok()
        })
    };
    Ok(match credential.mode {
        OtpMode::Totp {
            period,
            last_used_step,
        } => {
            let step = totp_step(now, period);
            (step.saturating_sub(window)..=step.saturating_add(window))
                .filter(|&candidate| reusable || last_used_step.is_none_or(|last| candidate > last))
                .find(|&candidate| matches(candidate))
                .map(|accepted| OtpCredential {
                    mode: OtpMode::Totp {
                        period,
                        last_used_step: Some(accepted),
                    },
                    ..credential.clone()
                })
        }
        OtpMode::Hotp { counter } => (counter..=counter.saturating_add(window))
            .find(|&candidate| matches(candidate))
            .and_then(|accepted| accepted.checked_add(1))
            .map(|next| OtpCredential {
                mode: OtpMode::Hotp { counter: next },
                ..credential.clone()
            }),
    })
}

/// A new 160-bit OTP secret, base32-encoded.
pub fn generate_secret() -> CryptoResult<Secret> {
    random_bytes(SECRET_BYTES).map(|bytes| Secret::new(base32(&bytes)))
}

/// The `otpauth://` URI authenticator apps scan as a QR code.
pub fn provisioning_uri(
    credential: &OtpCredential,
    issuer: &str,
    account: &str,
) -> CryptoResult<String> {
    let (kind, moving_factor) = match credential.mode {
        OtpMode::Totp { period, .. } => (
            otpauth::TOTP,
            (otpauth::PERIOD, period.as_secs().to_string()),
        ),
        OtpMode::Hotp { counter } => (otpauth::HOTP, (otpauth::COUNTER, counter.to_string())),
    };
    let algorithm = match credential.algorithm {
        OtpAlgorithm::Sha1 => otpauth::SHA1,
        OtpAlgorithm::Sha256 => otpauth::SHA256,
        OtpAlgorithm::Sha512 => otpauth::SHA512,
    };
    let digits = credential.digits.count().to_string();
    let base = [
        otpauth::URI_PREFIX,
        kind,
        otpauth::PATH_SEPARATOR,
        &label(issuer, account),
    ]
    .concat();
    Url::parse_with_params(
        &base,
        [
            (otpauth::SECRET, credential.secret.expose()),
            (otpauth::ISSUER, issuer),
            (otpauth::ALGORITHM, algorithm),
            (otpauth::DIGITS, &digits),
            (moving_factor.0, &moving_factor.1),
        ],
    )
    .map(String::from)
    .map_err(|e| CryptoError::malformed(format!("invalid provisioning URI: {e}")))
}

fn label(issuer: &str, account: &str) -> String {
    url::form_urlencoded::byte_serialize(
        [issuer, otpauth::LABEL_SEPARATOR, account]
            .concat()
            .as_bytes(),
    )
    .collect::<String>()
    .replace(FORM_SPACE, PERCENT_ENCODED_SPACE)
}

fn hmac_algorithm(algorithm: OtpAlgorithm) -> hmac::Algorithm {
    match algorithm {
        OtpAlgorithm::Sha1 => hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY,
        OtpAlgorithm::Sha256 => hmac::HMAC_SHA256,
        OtpAlgorithm::Sha512 => hmac::HMAC_SHA512,
    }
}

#[cfg(test)]
mod tests {
    use chrono::{DateTime, Utc};

    use super::*;

    const RFC_SECRET: &[u8] = b"12345678901234567890";

    fn credential(mode: OtpMode) -> OtpCredential {
        OtpCredential {
            secret: Secret::new(base32(RFC_SECRET)),
            algorithm: OtpAlgorithm::Sha1,
            digits: OtpDigits::Six,
            mode,
        }
    }

    fn at(seconds: i64) -> Timestamp {
        DateTime::<Utc>::from_timestamp(seconds, 0).unwrap()
    }

    #[test]
    fn hotp_matches_rfc_4226_test_vectors() {
        let expected = [
            "755224", "287082", "359152", "969429", "338314", "254676", "287922", "162583",
        ];
        for (counter, code) in (0..).zip(expected) {
            assert_eq!(
                hotp(RFC_SECRET, counter, OtpDigits::Six, OtpAlgorithm::Sha1).unwrap(),
                code
            );
        }
    }

    #[test]
    fn totp_matches_rfc_6238_test_vector() {
        let step = totp_step(at(59), Duration::from_secs(30));
        assert_eq!(
            hotp(RFC_SECRET, step, OtpDigits::Eight, OtpAlgorithm::Sha1).unwrap(),
            "94287082"
        );
    }

    #[test]
    fn totp_codes_are_single_use_unless_reusable() {
        let totp = credential(OtpMode::Totp {
            period: Duration::from_secs(30),
            last_used_step: None,
        });
        let now = at(1_111_111_109);
        let code = hotp(
            RFC_SECRET,
            totp_step(now, Duration::from_secs(30)),
            OtpDigits::Six,
            OtpAlgorithm::Sha1,
        )
        .unwrap();
        let used = verify(&totp, &code, now, 1, false).unwrap().unwrap();
        assert_eq!(verify(&used, &code, now, 1, false).unwrap(), None);
        assert!(verify(&used, &code, now, 1, true).unwrap().is_some());
        assert_eq!(verify(&totp, "000000", now, 1, false).unwrap(), None);
    }

    #[test]
    fn hotp_counter_advances_past_the_match() {
        let code = hotp(RFC_SECRET, 2, OtpDigits::Six, OtpAlgorithm::Sha1).unwrap();
        let next = verify(
            &credential(OtpMode::Hotp { counter: 1 }),
            &code,
            at(0),
            1,
            false,
        )
        .unwrap();
        assert_eq!(next.map(|c| c.mode), Some(OtpMode::Hotp { counter: 3 }));
    }

    #[test]
    fn hotp_rejects_the_last_counter() {
        let last = hotp(RFC_SECRET, u64::MAX, OtpDigits::Six, OtpAlgorithm::Sha1).unwrap();
        let credential = credential(OtpMode::Hotp {
            counter: u64::MAX - 1,
        });
        assert_eq!(verify(&credential, &last, at(0), 1, false).unwrap(), None);
        let before = hotp(RFC_SECRET, u64::MAX - 1, OtpDigits::Six, OtpAlgorithm::Sha1).unwrap();
        assert_eq!(
            verify(&credential, &before, at(0), 1, false)
                .unwrap()
                .map(|c| c.mode),
            Some(OtpMode::Hotp { counter: u64::MAX })
        );
    }

    #[test]
    fn provisioning_uri_encodes_label_and_parameters() {
        let totp = credential(OtpMode::Totp {
            period: Duration::from_secs(30),
            last_used_step: None,
        });
        let uri = provisioning_uri(&totp, "ACME Corp", "alice@example.com").unwrap();
        assert!(uri.starts_with("otpauth://totp/ACME%20Corp%3Aalice%40example.com?secret="));
        assert!(uri.ends_with("&issuer=ACME+Corp&algorithm=SHA1&digits=6&period=30"));
    }
}
