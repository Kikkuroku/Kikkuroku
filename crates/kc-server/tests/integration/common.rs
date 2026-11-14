//! Helpers the test modules share.

use std::time::Duration;

use chrono::Utc;
use kc_crypto::from_base32;
use kc_crypto::otp::{hotp, totp_step};
use kc_model::realm::{OtpAlgorithm, OtpDigits};
use kc_model::{CredentialData, OtpCredential, OtpMode, Secret, User};
use kc_server::config::OutboundConfig;

/// The domain of the addresses [`complete_profile`] gives users.
const EMAIL_DOMAIN: &str = "@example.com";
const FIRST_NAME: &str = "Test";
const LAST_NAME: &str = "User";
const OTP_SECRET: &str = "JBSWY3DPEHPK3PXP";
const OTP_PERIOD: Duration = Duration::from_secs(30);

/// `user` with the attributes the default user profile requires, where it has none: an
/// address after its username, and a name.
pub(crate) fn complete_profile(user: User) -> User {
    let named = User {
        first_name: user
            .first_name
            .clone()
            .or_else(|| Some(FIRST_NAME.to_owned())),
        last_name: user
            .last_name
            .clone()
            .or_else(|| Some(LAST_NAME.to_owned())),
        ..user
    };
    if named.email.is_some() {
        named
    } else {
        let address = [named.username.as_str(), EMAIL_DOMAIN].concat();
        named.with_email(address.parse().unwrap(), true)
    }
}

/// Outbound requests to the test's own servers on the loopback interface.
pub(crate) fn loopback() -> OutboundConfig {
    OutboundConfig {
        allowed_networks: ["127.0.0.0/8", "::1/128"]
            .into_iter()
            .map(|network| network.parse().unwrap())
            .collect(),
        ..OutboundConfig::default()
    }
}

/// A time-based code generator, whose codes [`otp_code`] gives.
pub(crate) fn otp() -> CredentialData {
    CredentialData::Otp(OtpCredential {
        secret: Secret::new(OTP_SECRET),
        algorithm: OtpAlgorithm::Sha1,
        digits: OtpDigits::Six,
        mode: OtpMode::Totp {
            period: OTP_PERIOD,
            last_used_step: None,
        },
    })
}

/// The code the generator of [`otp`] shows now.
pub(crate) fn otp_code() -> String {
    hotp(
        &from_base32(OTP_SECRET).unwrap(),
        totp_step(Utc::now(), OTP_PERIOD),
        OtpDigits::Six,
        OtpAlgorithm::Sha1,
    )
    .unwrap()
}
