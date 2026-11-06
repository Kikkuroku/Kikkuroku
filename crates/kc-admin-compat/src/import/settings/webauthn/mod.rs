mod policy;

use kc_admin_api::representation::settings::WebAuthnSettingsRepresentation;
use serde::Deserialize;

use self::policy::KcPolicy;
use super::Unsettled;

/// Keycloak's two WebAuthn policies: security keys as a second factor (`webAuthnPolicy…`) and
/// passkeys (`webAuthnPolicyPasswordless…`).
#[derive(Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", default)]
#[expect(clippy::struct_field_names, reason = "Keycloak's member names")]
pub(crate) struct KcWebAuthn {
    web_authn_policy_rp_entity_name: Option<String>,
    web_authn_policy_signature_algorithms: Option<Vec<String>>,
    web_authn_policy_rp_id: Option<String>,
    web_authn_policy_attestation_conveyance_preference: Option<String>,
    web_authn_policy_authenticator_attachment: Option<String>,
    web_authn_policy_require_resident_key: Option<String>,
    web_authn_policy_resident_key: Option<String>,
    web_authn_policy_user_verification_requirement: Option<String>,
    web_authn_policy_create_timeout: Option<i64>,
    web_authn_policy_avoid_same_authenticator_register: Option<bool>,
    web_authn_policy_acceptable_aaguids: Option<Vec<String>>,
    web_authn_policy_extra_origins: Option<Vec<String>>,
    web_authn_policy_passwordless_rp_entity_name: Option<String>,
    web_authn_policy_passwordless_signature_algorithms: Option<Vec<String>>,
    web_authn_policy_passwordless_rp_id: Option<String>,
    web_authn_policy_passwordless_attestation_conveyance_preference: Option<String>,
    web_authn_policy_passwordless_authenticator_attachment: Option<String>,
    web_authn_policy_passwordless_require_resident_key: Option<String>,
    web_authn_policy_passwordless_resident_key: Option<String>,
    web_authn_policy_passwordless_user_verification_requirement: Option<String>,
    web_authn_policy_passwordless_create_timeout: Option<i64>,
    web_authn_policy_passwordless_avoid_same_authenticator_register: Option<bool>,
    web_authn_policy_passwordless_acceptable_aaguids: Option<Vec<String>>,
    web_authn_policy_passwordless_extra_origins: Option<Vec<String>>,
    web_authn_policy_passwordless_passkeys_enabled: Option<bool>,
}

impl KcWebAuthn {
    /// The native group, if the export sets any of it.
    pub(crate) fn group(&self) -> Result<Option<WebAuthnSettingsRepresentation>, Unsettled> {
        if *self == Self::default() {
            return Ok(None);
        }
        let defaults = WebAuthnSettingsRepresentation::default();
        Ok(Some(WebAuthnSettingsRepresentation {
            second_factor: self.second_factor().native(defaults.second_factor)?,
            passwordless: self.passwordless().native(defaults.passwordless)?,
            passkeys_enabled: self.web_authn_policy_passwordless_passkeys_enabled == Some(true),
        }))
    }

    fn second_factor(&self) -> KcPolicy<'_> {
        KcPolicy {
            rp_entity_name: self.web_authn_policy_rp_entity_name.as_deref(),
            signature_algorithms: self.web_authn_policy_signature_algorithms.as_deref(),
            rp_id: self.web_authn_policy_rp_id.as_deref(),
            attestation_conveyance_preference: self
                .web_authn_policy_attestation_conveyance_preference
                .as_deref(),
            authenticator_attachment: self.web_authn_policy_authenticator_attachment.as_deref(),
            require_resident_key: self.web_authn_policy_require_resident_key.as_deref(),
            resident_key: self.web_authn_policy_resident_key.as_deref(),
            user_verification_requirement: self
                .web_authn_policy_user_verification_requirement
                .as_deref(),
            create_timeout: self.web_authn_policy_create_timeout,
            avoid_same_authenticator_register: self
                .web_authn_policy_avoid_same_authenticator_register,
            acceptable_aaguids: self.web_authn_policy_acceptable_aaguids.as_deref(),
            extra_origins: self.web_authn_policy_extra_origins.as_deref(),
        }
    }

    fn passwordless(&self) -> KcPolicy<'_> {
        KcPolicy {
            rp_entity_name: self.web_authn_policy_passwordless_rp_entity_name.as_deref(),
            signature_algorithms: self
                .web_authn_policy_passwordless_signature_algorithms
                .as_deref(),
            rp_id: self.web_authn_policy_passwordless_rp_id.as_deref(),
            attestation_conveyance_preference: self
                .web_authn_policy_passwordless_attestation_conveyance_preference
                .as_deref(),
            authenticator_attachment: self
                .web_authn_policy_passwordless_authenticator_attachment
                .as_deref(),
            require_resident_key: self
                .web_authn_policy_passwordless_require_resident_key
                .as_deref(),
            resident_key: self.web_authn_policy_passwordless_resident_key.as_deref(),
            user_verification_requirement: self
                .web_authn_policy_passwordless_user_verification_requirement
                .as_deref(),
            create_timeout: self.web_authn_policy_passwordless_create_timeout,
            avoid_same_authenticator_register: self
                .web_authn_policy_passwordless_avoid_same_authenticator_register,
            acceptable_aaguids: self
                .web_authn_policy_passwordless_acceptable_aaguids
                .as_deref(),
            extra_origins: self.web_authn_policy_passwordless_extra_origins.as_deref(),
        }
    }
}

#[cfg(test)]
mod tests;
