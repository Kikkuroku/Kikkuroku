use std::collections::BTreeSet;

use kc_admin_api::representation::settings::WebAuthnPolicyRepresentation;
use kc_model::DomainName;
use kc_model::realm::{CoseAlgorithm, WebAuthnRequirement};
use serde::de::DeserializeOwned;
use serde_json::Value;

use super::super::{Unsettled, positive};
use crate::vocabulary::realm_setting::webauthn;

/// One of Keycloak's two WebAuthn policies, by reference into the export.
#[derive(Debug, Default)]
pub(super) struct KcPolicy<'a> {
    pub(super) rp_entity_name: Option<&'a str>,
    pub(super) signature_algorithms: Option<&'a [String]>,
    pub(super) rp_id: Option<&'a str>,
    pub(super) attestation_conveyance_preference: Option<&'a str>,
    pub(super) authenticator_attachment: Option<&'a str>,
    pub(super) require_resident_key: Option<&'a str>,
    pub(super) resident_key: Option<&'a str>,
    pub(super) user_verification_requirement: Option<&'a str>,
    pub(super) create_timeout: Option<i64>,
    pub(super) avoid_same_authenticator_register: Option<bool>,
    pub(super) acceptable_aaguids: Option<&'a [String]>,
    pub(super) extra_origins: Option<&'a [String]>,
}

impl KcPolicy<'_> {
    /// The native policy; what the export leaves out or does not specify is `defaults`'.
    /// Algorithms keycloak-rs does not verify are left out.
    pub(super) fn native(
        &self,
        defaults: WebAuthnPolicyRepresentation,
    ) -> Result<WebAuthnPolicyRepresentation, Unsettled> {
        let algorithms: Vec<CoseAlgorithm> = self
            .signature_algorithms
            .unwrap_or_default()
            .iter()
            .filter_map(|name| from_text(name).ok())
            .collect();
        Ok(WebAuthnPolicyRepresentation {
            relying_party_name: specified(self.rp_entity_name)
                .map_or(defaults.relying_party_name, str::to_owned),
            relying_party_id: specified(self.rp_id)
                .map(|id| {
                    id.parse::<DomainName>()
                        .map_err(|_| invalid(webauthn::RP_ID, id))
                })
                .transpose()?,
            algorithms: if algorithms.is_empty() {
                defaults.algorithms
            } else {
                algorithms
            },
            attestation: choice(
                webauthn::ATTESTATION,
                self.attestation_conveyance_preference,
            )?,
            authenticator_attachment: choice(
                webauthn::AUTHENTICATOR_ATTACHMENT,
                self.authenticator_attachment,
            )?,
            resident_key: self.resident_key()?,
            user_verification: choice(
                webauthn::USER_VERIFICATION,
                self.user_verification_requirement,
            )?,
            timeout_seconds: positive(self.create_timeout),
            avoid_same_authenticator: self.avoid_same_authenticator_register == Some(true),
            acceptable_aaguids: parsed(webauthn::ACCEPTABLE_AAGUIDS, self.acceptable_aaguids)?,
            extra_origins: parsed(webauthn::EXTRA_ORIGINS, self.extra_origins)?,
            ..defaults
        })
    }

    /// `residentKey`, else Keycloak's former `requireResidentKey` (`Yes`, `No`).
    fn resident_key(&self) -> Result<Option<WebAuthnRequirement>, Unsettled> {
        match (
            specified(self.resident_key),
            specified(self.require_resident_key),
        ) {
            (Some(_), _) => choice(webauthn::RESIDENT_KEY, self.resident_key),
            (None, Some(webauthn::YES)) => Ok(Some(WebAuthnRequirement::Required)),
            (None, Some(webauthn::NO)) => Ok(Some(WebAuthnRequirement::Discouraged)),
            (None, Some(other)) => Err(invalid(webauthn::REQUIRE_RESIDENT_KEY, other)),
            (None, None) => Ok(None),
        }
    }
}

/// `raw` unless blank or `not specified`.
fn specified(raw: Option<&str>) -> Option<&str> {
    raw.filter(|raw| !raw.is_empty() && *raw != webauthn::NOT_SPECIFIED)
}

/// The native choice Keycloak's `raw` names, compared in lower case.
fn choice<T: DeserializeOwned>(
    setting: &'static str,
    raw: Option<&str>,
) -> Result<Option<T>, Unsettled> {
    specified(raw)
        .map(|raw| from_text(&raw.to_lowercase()).map_err(|()| invalid(setting, raw)))
        .transpose()
}

fn from_text<T: DeserializeOwned>(text: &str) -> Result<T, ()> {
    serde_json::from_value(Value::String(text.to_owned())).map_err(|_| ())
}

fn parsed<T: std::str::FromStr + Ord>(
    setting: &'static str,
    raw: Option<&[String]>,
) -> Result<BTreeSet<T>, Unsettled> {
    raw.unwrap_or_default()
        .iter()
        .map(|item| item.parse().map_err(|_| invalid(setting, item)))
        .collect()
}

fn invalid(setting: &'static str, value: &str) -> Unsettled {
    Unsettled::Invalid {
        setting,
        value: value.to_owned(),
    }
}
