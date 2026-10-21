use std::collections::BTreeSet;

use kc_model::realm::{
    AttestationConveyance, AuthenticatorAttachment, CoseAlgorithm, WebAuthnPolicy,
    WebAuthnRequirement,
};
use kc_model::{AuthenticatorTransport, WebAuthnCredential};
use serde::Serialize;

use crate::encoding::base64url;
use crate::vocabulary::webauthn::PUBLIC_KEY;
use crate::webauthn::cose::cose_identifier;
use crate::webauthn::relying_party::{Challenge, RelyingParty};

/// Offered when the realm policy names no algorithm (the browser default).
const DEFAULT_ALGORITHMS: [CoseAlgorithm; 2] = [CoseAlgorithm::Es256, CoseAlgorithm::Rs256];

/// The algorithms `policy` accepts for new credentials.
pub fn allowed_algorithms(policy: &WebAuthnPolicy) -> &[CoseAlgorithm] {
    if policy.algorithms.is_empty() {
        &DEFAULT_ALGORITHMS
    } else {
        &policy.algorithms
    }
}

/// `PublicKeyCredentialCreationOptionsJSON` (WebAuthn section 5.4), what the browser needs to
/// create a credential.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CreationOptions {
    rp: RelyingPartyEntity,
    pub(crate) user: UserEntity,
    pub(crate) challenge: String,
    pub_key_cred_params: Vec<CredentialParameters>,
    #[serde(skip_serializing_if = "Option::is_none")]
    timeout: Option<u64>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    exclude_credentials: Vec<CredentialDescriptor>,
    authenticator_selection: AuthenticatorSelection,
    #[serde(skip_serializing_if = "Option::is_none")]
    attestation: Option<AttestationConveyance>,
}

impl CreationOptions {
    /// Options for registering a credential of `user` under `policy`; `exclude` lists the
    /// credentials the authenticator must not already hold.
    pub fn new(
        policy: &WebAuthnPolicy,
        relying_party: &RelyingParty,
        user: UserEntity,
        challenge: &Challenge,
        exclude: Vec<CredentialDescriptor>,
    ) -> Self {
        Self {
            rp: RelyingPartyEntity {
                id: relying_party.id().to_owned(),
                name: relying_party.name().to_owned(),
            },
            user,
            challenge: challenge.encoded(),
            pub_key_cred_params: allowed_algorithms(policy)
                .iter()
                .map(|&algorithm| CredentialParameters {
                    kind: PUBLIC_KEY,
                    alg: cose_identifier(algorithm),
                })
                .collect(),
            timeout: timeout(policy),
            exclude_credentials: exclude,
            authenticator_selection: AuthenticatorSelection {
                authenticator_attachment: policy.authenticator_attachment,
                resident_key: policy.resident_key,
                require_resident_key: policy.resident_key == Some(WebAuthnRequirement::Required),
                user_verification: policy.user_verification,
            },
            attestation: policy.attestation,
        }
    }

    pub fn rp_id(&self) -> &str {
        &self.rp.id
    }

    pub fn challenge(&self) -> &str {
        &self.challenge
    }
}

/// `PublicKeyCredentialRequestOptionsJSON` (WebAuthn section 5.5), what the browser needs to
/// get an assertion.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RequestOptions {
    pub(crate) challenge: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    timeout: Option<u64>,
    pub(crate) rp_id: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    allow_credentials: Vec<CredentialDescriptor>,
    #[serde(skip_serializing_if = "Option::is_none")]
    user_verification: Option<WebAuthnRequirement>,
}

impl RequestOptions {
    /// Options for an assertion under `policy`; an empty `allow` asks for a discoverable
    /// credential.
    pub fn new(
        policy: &WebAuthnPolicy,
        relying_party: &RelyingParty,
        challenge: &Challenge,
        allow: Vec<CredentialDescriptor>,
    ) -> Self {
        Self {
            challenge: challenge.encoded(),
            timeout: timeout(policy),
            rp_id: relying_party.id().to_owned(),
            allow_credentials: allow,
            user_verification: policy.user_verification,
        }
    }

    pub fn rp_id(&self) -> &str {
        &self.rp_id
    }

    pub fn challenge(&self) -> &str {
        &self.challenge
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct RelyingPartyEntity {
    id: String,
    name: String,
}

/// `PublicKeyCredentialUserEntityJSON`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UserEntity {
    /// The user handle, base64url.
    pub(crate) id: String,
    name: String,
    display_name: String,
}

impl UserEntity {
    pub fn new(handle: &[u8], name: impl Into<String>, display_name: impl Into<String>) -> Self {
        Self {
            id: base64url(handle),
            name: name.into(),
            display_name: display_name.into(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct CredentialParameters {
    #[serde(rename = "type")]
    kind: &'static str,
    alg: i64,
}

/// `PublicKeyCredentialDescriptorJSON`: a credential the browser should use or avoid.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CredentialDescriptor {
    #[serde(rename = "type")]
    kind: &'static str,
    id: String,
    #[serde(skip_serializing_if = "BTreeSet::is_empty")]
    transports: BTreeSet<AuthenticatorTransport>,
}

impl CredentialDescriptor {
    pub fn of(credential: &WebAuthnCredential) -> Self {
        Self {
            kind: PUBLIC_KEY,
            id: credential.credential_id.clone(),
            transports: credential.transports.clone(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
struct AuthenticatorSelection {
    #[serde(skip_serializing_if = "Option::is_none")]
    authenticator_attachment: Option<AuthenticatorAttachment>,
    #[serde(skip_serializing_if = "Option::is_none")]
    resident_key: Option<WebAuthnRequirement>,
    require_resident_key: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    user_verification: Option<WebAuthnRequirement>,
}

fn timeout(policy: &WebAuthnPolicy) -> Option<u64> {
    policy
        .timeout
        .and_then(|timeout| u64::try_from(timeout.as_millis()).ok())
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use serde_json::json;
    use url::Url;

    use super::*;

    #[test]
    fn creation_options_follow_the_policy() {
        let policy = WebAuthnPolicy {
            timeout: Some(Duration::from_secs(60)),
            attestation: Some(AttestationConveyance::Direct),
            ..WebAuthnPolicy::passwordless()
        };
        let rp = RelyingParty::new(&policy, &Url::parse("https://login.example").unwrap()).unwrap();
        let challenge = Challenge::decode("AAEC").unwrap();
        let options = CreationOptions::new(
            &policy,
            &rp,
            UserEntity::new(&[1, 2, 3], "jane", "Jane Doe"),
            &challenge,
            Vec::new(),
        );
        assert_eq!(
            serde_json::to_value(&options).unwrap(),
            json!({
                "rp": {"id": "login.example", "name": "keycloak-rs"},
                "user": {"id": "AQID", "name": "jane", "displayName": "Jane Doe"},
                "challenge": "AAEC",
                "pubKeyCredParams": [
                    {"type": "public-key", "alg": -7},
                    {"type": "public-key", "alg": -257}
                ],
                "timeout": 60000,
                "authenticatorSelection": {
                    "residentKey": "required",
                    "requireResidentKey": true,
                    "userVerification": "required"
                },
                "attestation": "direct"
            })
        );
    }

    #[test]
    fn request_options_list_allowed_credentials() {
        let policy = WebAuthnPolicy::default();
        let rp = RelyingParty::new(&policy, &Url::parse("https://login.example").unwrap()).unwrap();
        let credential = WebAuthnCredential {
            credential_id: "Y3JlZA".to_owned(),
            public_key: String::new(),
            aaguid: None,
            sign_count: 0,
            transports: BTreeSet::from([AuthenticatorTransport::Usb]),
            backup: kc_model::BackupState::SingleDevice,
            attestation: kc_model::AttestationFormat::None,
            passkey: false,
        };
        let options = RequestOptions::new(
            &policy,
            &rp,
            &Challenge::decode("AAEC").unwrap(),
            vec![CredentialDescriptor::of(&credential)],
        );
        assert_eq!(
            serde_json::to_value(&options).unwrap(),
            json!({
                "challenge": "AAEC",
                "rpId": "login.example",
                "allowCredentials": [{"type": "public-key", "id": "Y3JlZA", "transports": ["usb"]}]
            })
        );
    }
}
