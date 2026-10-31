//! The secrets a seeded tenant holds, and the names its rows are found by.

use chrono::{TimeZone, Utc};
use kc_model::Timestamp;

pub(super) const SMTP_PASSWORD: &str = "smtp-Pa55-7qX9";
pub(super) const IDENTIFIER_SECRET: &str = "ident-S3cret-4Lb2";
pub(super) const PROVIDER_SECRET: &str = "idp-S3cret-9Hk1";
pub(super) const BIND_PASSWORD: &str = "ldap-Bind-2Wm8";
pub(super) const OTP_SEED: &str = "OTPSEEDJBSWY3DPE";
pub(super) const KEY_MATERIAL: &str = "hmac-K3y-8Jd5";
pub(super) const BROKER_TOKEN: &str = "broker-T0ken-3Zq6";
pub(super) const MAIL_SUBJECT: &str = "Code 4711-Sub";
pub(super) const MAIL_TEXT: &str = "https://auth.example/action?key=T3xt-Link-8Pq2";
pub(super) const MAIL_HTML: &str = "<a href=https://auth.example/action?key=Html-Link-5Rv7>";
pub(super) const SETUP_SEED: &str = "SETUPSEEDMZXW6YTB";
pub(super) const SECRETS: [&str; 11] = [
    SMTP_PASSWORD,
    IDENTIFIER_SECRET,
    PROVIDER_SECRET,
    BIND_PASSWORD,
    OTP_SEED,
    KEY_MATERIAL,
    BROKER_TOKEN,
    MAIL_SUBJECT,
    MAIL_TEXT,
    MAIL_HTML,
    SETUP_SEED,
];
/// The secrets of the queued e-mail, which an update leaves as enqueued.
pub(super) const QUEUED_MESSAGE: usize = 3;
pub(super) const SEALED: &str = "$kc-sealed$";
pub(super) const PROVIDER: &str = "corp";
pub(super) const REALMS: &str = "realms";
pub(super) const NAME: &str = "name";
pub(super) const SETTINGS: &str = "settings";
pub(super) const FEDERATED_IDENTITIES: &str = "federated_identities";
pub(super) const TOKEN: &str = "token";
pub(super) const DATA_KEYS: &str = "data_keys";
pub(super) const SETUP_NOTE: &str = "totp-secret";
pub(super) const BROWSER_BINDING: &str = "$test$browser";
pub(super) const LOGIN_DAYS: i64 = 1;

pub(super) fn at() -> Timestamp {
    Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0)
        .single()
        .expect("valid timestamp")
}

pub(super) fn parse<T: std::str::FromStr<Err: std::fmt::Debug>>(raw: &str) -> T {
    raw.parse().expect("valid test value")
}
