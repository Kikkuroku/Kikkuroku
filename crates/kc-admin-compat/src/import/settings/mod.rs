//! Keycloak's realm settings as the setting groups of the realm document.

mod acr;
mod brute_force;
mod events;
mod headers;
mod locales;
mod login;
mod oauth;
mod otp;
mod password_policy;
mod sessions;
mod tokens;
mod user_profile;
mod webauthn;

use std::collections::BTreeMap;

use kc_admin_api::representation::settings::AccountSettingsRepresentation;
use kc_admin_api::transfer::SettingsDocument;
use serde::Deserialize;
use serde_json::Value;

use self::brute_force::KcBruteForce;
use self::events::KcEvents;
use self::headers::KcHeaders;
use self::locales::KcLocales;
use self::login::KcLogin;
use self::oauth::KcOAuth;
use self::otp::KcOtp;
use self::sessions::KcSessions;
use self::tokens::KcTokens;
use self::webauthn::KcWebAuthn;

/// The members of Keycloak's `RealmRepresentation` with a native setting group.
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct KcRealmSettings {
    #[serde(flatten)]
    tokens: KcTokens,
    #[serde(flatten)]
    sessions: KcSessions,
    #[serde(flatten)]
    login: KcLogin,
    #[serde(flatten)]
    brute_force: KcBruteForce,
    #[serde(flatten)]
    otp: KcOtp,
    #[serde(flatten)]
    events: KcEvents,
    #[serde(flatten)]
    locales: KcLocales,
    #[serde(flatten)]
    headers: KcHeaders,
    #[serde(flatten)]
    oauth: KcOAuth,
    #[serde(flatten)]
    webauthn: KcWebAuthn,
    #[serde(default)]
    password_policy: Option<String>,
    /// Settings Keycloak keeps as realm attributes, all as text.
    #[serde(default)]
    attributes: BTreeMap<String, String>,
    /// The realm's components by type; the user profile is one.
    #[serde(default)]
    components: Value,
}

/// Why a realm setting of Keycloak's export was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Unsettled {
    /// A value keycloak-rs does not read, such as an unknown OTP algorithm.
    Invalid {
        setting: &'static str,
        value: String,
    },
    /// A password policy rule without a counterpart.
    Unsupported {
        setting: &'static str,
        value: String,
    },
}

impl KcRealmSettings {
    /// The groups the export sets; the native import checks each like a `PUT` of it.
    pub(crate) fn to_document(&self) -> Result<SettingsDocument, Unsettled> {
        let policies = self
            .password_policy
            .as_deref()
            .map(password_policy::policies)
            .transpose()?;
        let (password_policy, max_auth_age) = policies
            .map(|policies| (Some(policies.password), policies.max_auth_age))
            .unwrap_or_default();
        Ok(SettingsDocument {
            login: self.login.group(),
            sessions: self.sessions.group(),
            tokens: self.tokens.group()?,
            brute_force: self.brute_force.group()?,
            password_policy,
            otp_policy: self.otp.group()?,
            events: self.events.group(&self.attributes)?,
            locales: self.locales.group()?,
            security_headers: self.headers.group(),
            oauth: self.oauth.group(&self.attributes)?,
            acr_levels: acr::acr_levels(&self.attributes)?,
            webauthn: self.webauthn.group()?,
            user_profile: user_profile::user_profile(&self.components)?,
            account: max_auth_age.map(|seconds| AccountSettingsRepresentation {
                reauthentication_seconds: seconds,
                level: None,
            }),
            ..SettingsDocument::default()
        })
    }
}

/// A positive number; none at zero or less.
fn positive(value: Option<i64>) -> Option<u64> {
    non_negative(value).filter(|value| *value > 0)
}

fn non_negative(value: Option<i64>) -> Option<u64> {
    value.and_then(|value| u64::try_from(value).ok())
}

/// The realm attribute `name` as a number, if the export sets it.
fn attribute(
    attributes: &BTreeMap<String, String>,
    name: &'static str,
) -> Result<Option<i64>, Unsettled> {
    attributes
        .get(name)
        .map(|raw| {
            raw.trim().parse().map_err(|_| Unsettled::Invalid {
                setting: name,
                value: raw.clone(),
            })
        })
        .transpose()
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;

    fn document(export: Value) -> Result<SettingsDocument, Unsettled> {
        serde_json::from_value::<KcRealmSettings>(export)
            .unwrap()
            .to_document()
    }

    #[test]
    fn a_keycloak_realm_s_settings_fill_their_groups() {
        let read = document(json!({
            "accessTokenLifespan": 120, "ssoSessionIdleTimeout": 900, "verifyEmail": true,
            "bruteForceProtected": true, "otpPolicyDigits": 8,
            "passwordPolicy": "length(12) and maxAuthAge(600)",
            "unrelated": "ignored",
        }))
        .unwrap();
        let shown = serde_json::to_value(&read).unwrap();
        let filled: Vec<&str> = shown
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(
            filled,
            [
                "account",
                "bruteForce",
                "login",
                "otpPolicy",
                "passwordPolicy",
                "sessions",
                "tokens"
            ]
        );
        assert_eq!(read.account.unwrap().reauthentication_seconds, 600);
    }

    #[test]
    fn exports_without_settings_keep_the_new_realm_s() {
        assert!(document(json!({"realm": "shop"})).unwrap().is_empty());
        assert!(
            document(json!({"passwordPolicy": ""}))
                .unwrap()
                .account
                .is_none()
        );
    }

    #[test]
    fn refused_settings_stop_the_import() {
        assert!(matches!(
            document(json!({"passwordPolicy": "passwordBlacklist(top.txt)"})),
            Err(Unsettled::Unsupported { .. })
        ));
        assert!(matches!(
            document(json!({"otpPolicyAlgorithm": "HmacMD5"})),
            Err(Unsettled::Invalid { .. })
        ));
    }

    #[test]
    fn only_positive_numbers_are_limits() {
        assert_eq!(positive(Some(5)), Some(5));
        assert_eq!(positive(Some(0)), None);
        assert_eq!(positive(Some(-1)), None);
        assert_eq!(non_negative(Some(0)), Some(0));
        assert_eq!(non_negative(None), None);
    }
}
