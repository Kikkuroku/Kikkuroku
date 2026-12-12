use std::collections::BTreeSet;

use kc_crypto::webauthn::usable_attestation_roots;
use kc_model::realm::{
    AttestationConveyance, AuthenticatorAttachment, CoseAlgorithm, CredentialPolicies,
    SignCountRegression, WebAuthnPolicy, WebAuthnRequirement,
};
use kc_model::validation::{Refused, Validated, both, validated};
use kc_model::{DomainName, Invalid, Realm, X509Certificate};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use url::Url;
use uuid::Uuid;

use super::SettingsGroup;
use crate::representation::{from_seconds, positive, seconds};
use crate::vocabulary::{field, settings};

/// Why attestation roots are refused.
const NOT_CERTIFICATES: &str = "every root is the base64 of a DER certificate";

/// How the realm registers and checks security keys and passkeys.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct WebAuthnSettingsRepresentation {
    /// Security keys as a second factor.
    pub second_factor: WebAuthnPolicyRepresentation,
    /// Passkeys: WebAuthn as a first factor.
    pub passwordless: WebAuthnPolicyRepresentation,
    /// Offer passkeys on the username form.
    pub passkeys_enabled: bool,
}

/// A WebAuthn policy; unset choices are left to the browser.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct WebAuthnPolicyRepresentation {
    pub relying_party_name: String,
    /// Unset: the host of the server's URL.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub relying_party_id: Option<DomainName>,
    /// The signature algorithms accepted, most preferred first.
    pub algorithms: Vec<CoseAlgorithm>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attestation: Option<AttestationConveyance>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub authenticator_attachment: Option<AuthenticatorAttachment>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resident_key: Option<WebAuthnRequirement>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_verification: Option<WebAuthnRequirement>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timeout_seconds: Option<u64>,
    /// Refuse registering an authenticator the user registered already.
    pub avoid_same_authenticator: bool,
    /// Authenticator models allowed to register; empty: any. Needs `attestationRoots`.
    pub acceptable_aaguids: BTreeSet<Uuid>,
    /// The attestation root certificates of the acceptable models, each the standard base64
    /// of its DER: only an authenticator whose attestation one of them vouches for counts as
    /// its model.
    pub attestation_roots: Vec<String>,
    /// Origins besides the server's that ceremonies may come from.
    pub extra_origins: BTreeSet<Url>,
    pub sign_count_regression: SignCountRegression,
}

impl Default for WebAuthnSettingsRepresentation {
    fn default() -> Self {
        Self::of(&CredentialPolicies::default())
    }
}

impl Default for WebAuthnPolicyRepresentation {
    fn default() -> Self {
        Self::from(&WebAuthnPolicy::default())
    }
}

impl WebAuthnSettingsRepresentation {
    fn of(credentials: &CredentialPolicies) -> Self {
        Self {
            second_factor: (&credentials.webauthn).into(),
            passwordless: (&credentials.passwordless).into(),
            passkeys_enabled: credentials.passkeys_enabled,
        }
    }
}

impl From<&WebAuthnPolicy> for WebAuthnPolicyRepresentation {
    fn from(policy: &WebAuthnPolicy) -> Self {
        Self {
            relying_party_name: policy.relying_party_name.clone(),
            relying_party_id: policy.relying_party_id.clone(),
            algorithms: policy.algorithms.clone(),
            attestation: policy.attestation,
            authenticator_attachment: policy.authenticator_attachment,
            resident_key: policy.resident_key,
            user_verification: policy.user_verification,
            timeout_seconds: policy.timeout.map(seconds),
            avoid_same_authenticator: policy.avoid_same_authenticator,
            acceptable_aaguids: policy.acceptable_aaguids.clone(),
            attestation_roots: policy
                .attestation_roots
                .iter()
                .map(|root| root.as_str().to_owned())
                .collect(),
            extra_origins: policy.extra_origins.clone(),
            sign_count_regression: policy.sign_count_regression,
        }
    }
}

impl WebAuthnPolicyRepresentation {
    /// The policy, or errors on the members of `member`: a name, at least one algorithm, each
    /// once, a positive timeout, bare origins, and attestation roots that are certificates,
    /// at least one when acceptable models are named.
    fn policy(self, member: &str) -> Validated<WebAuthnPolicy> {
        let name = self.relying_party_name.trim().to_owned();
        let unique: BTreeSet<CoseAlgorithm> = self.algorithms.iter().copied().collect();
        let roots: Vec<X509Certificate> = self
            .attestation_roots
            .iter()
            .map(|root| X509Certificate::new(root.trim()))
            .collect();
        let errors: Vec<Refused> = [
            name.is_empty()
                .then(|| Refused::new(field::RELYING_PARTY_NAME, Invalid::Required)),
            self.algorithms
                .is_empty()
                .then(|| Refused::new(field::ALGORITHMS, Invalid::Empty)),
            (unique.len() < self.algorithms.len())
                .then(|| Refused::new(field::ALGORITHMS, Invalid::Duplicate)),
            self.timeout_seconds
                .and_then(|timeout| positive(field::TIMEOUT, timeout)),
            (!self.acceptable_aaguids.is_empty() && roots.is_empty())
                .then(|| Refused::new(field::ATTESTATION_ROOTS, Invalid::Required)),
            (!usable_attestation_roots(&roots)).then(|| {
                Refused::new(
                    field::ATTESTATION_ROOTS,
                    Invalid::Malformed {
                        reason: NOT_CERTIFICATES.to_owned(),
                    },
                )
            }),
        ]
        .into_iter()
        .flatten()
        .chain(
            self.extra_origins
                .iter()
                .filter(|origin| !bare_origin(origin))
                .map(|origin| {
                    Refused::new(
                        field::EXTRA_ORIGINS,
                        Invalid::Malformed {
                            reason: origin.to_string(),
                        },
                    )
                }),
        )
        .map(|error| error.within(member))
        .collect();
        validated(
            WebAuthnPolicy {
                relying_party_name: name,
                relying_party_id: self.relying_party_id,
                algorithms: self.algorithms,
                attestation: self.attestation,
                authenticator_attachment: self.authenticator_attachment,
                resident_key: self.resident_key,
                user_verification: self.user_verification,
                timeout: self.timeout_seconds.map(from_seconds),
                avoid_same_authenticator: self.avoid_same_authenticator,
                acceptable_aaguids: self.acceptable_aaguids,
                attestation_roots: roots,
                extra_origins: self.extra_origins,
                sign_count_regression: self.sign_count_regression,
            },
            errors,
        )
    }
}

/// Whether `url` is an origin alone: a scheme, host and port without path, query or fragment.
fn bare_origin(url: &Url) -> bool {
    url.origin().is_tuple()
        && url.path() == ROOT
        && url.query().is_none()
        && url.fragment().is_none()
}

const ROOT: &str = "/";

impl SettingsGroup for WebAuthnSettingsRepresentation {
    const SEGMENT: &'static str = settings::WEBAUTHN;

    fn read(realm: &Realm) -> Self {
        Self::of(&realm.credentials)
    }

    fn apply(self, realm: Realm) -> Validated<Realm> {
        let second_factor = self.second_factor.policy(field::SECOND_FACTOR);
        let passwordless = self.passwordless.policy(field::PASSWORDLESS);
        let (webauthn, passwordless) = both(second_factor, passwordless)?;
        Ok(Realm {
            credentials: CredentialPolicies {
                webauthn,
                passwordless,
                passkeys_enabled: self.passkeys_enabled,
                ..realm.credentials
            },
            ..realm
        })
    }
}
