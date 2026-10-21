use std::fmt;

use aws_lc_rs::constant_time::verify_slices_are_equal;
use aws_lc_rs::digest::{SHA256, digest};
use kc_model::UserId;
use kc_model::realm::WebAuthnPolicy;
use url::{Origin, Url};
use uuid::Uuid;

use crate::encoding::{base64url, from_base64url};
use crate::error::CryptoResult;
use crate::random::random_bytes;
use crate::vocabulary::webauthn::CHALLENGE_BYTES;
use crate::webauthn::error::{WebAuthnError, WebAuthnResult};

/// The WebAuthn user handle of `user`: the bytes of the user id.
pub fn user_handle(user: UserId) -> Vec<u8> {
    user.as_uuid().as_bytes().to_vec()
}

/// The user a [`user_handle`] names.
pub fn user_of(handle: &[u8]) -> Option<UserId> {
    Uuid::from_slice(handle).ok().map(UserId::from_uuid)
}

/// Who credentials are scoped to: the relying party id, its display name and the origins
/// ceremonies may run on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelyingParty {
    id: String,
    name: String,
    origins: Vec<Origin>,
}

impl RelyingParty {
    /// The relying party of `policy` on the server at `server`: the policy's id or else the
    /// server's host; the server's origin and the policy's extra origins.
    pub fn new(policy: &WebAuthnPolicy, server: &Url) -> WebAuthnResult<Self> {
        let id = policy
            .relying_party_id
            .as_ref()
            .map(|id| id.as_str().to_owned())
            .or_else(|| server.host_str().map(str::to_owned))
            .ok_or(WebAuthnError::malformed())?;
        let origins = std::iter::once(server)
            .chain(&policy.extra_origins)
            .map(Url::origin)
            .filter(Origin::is_tuple)
            .collect();
        Ok(Self {
            id,
            name: policy.relying_party_name.clone(),
            origins,
        })
    }

    pub fn id(&self) -> &str {
        &self.id
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub(crate) fn id_hash(&self) -> Vec<u8> {
        digest(&SHA256, self.id.as_bytes()).as_ref().to_vec()
    }

    pub(crate) fn allows(&self, origin: &str) -> bool {
        Url::parse(origin)
            .map(|url| url.origin())
            .is_ok_and(|origin| self.origins.contains(&origin))
    }
}

/// A random, single-use ceremony challenge.
#[derive(Clone, PartialEq, Eq)]
pub struct Challenge(Vec<u8>);

impl Challenge {
    pub fn generate() -> CryptoResult<Self> {
        random_bytes(CHALLENGE_BYTES).map(Self)
    }

    /// A challenge kept as [`Challenge::encoded`].
    pub fn decode(encoded: &str) -> WebAuthnResult<Self> {
        from_base64url(encoded)
            .map(Self)
            .map_err(|_| WebAuthnError::malformed())
    }

    pub fn encoded(&self) -> String {
        base64url(&self.0)
    }

    pub(crate) fn matches(&self, encoded: &str) -> bool {
        from_base64url(encoded)
            .is_ok_and(|candidate| verify_slices_are_equal(&candidate, &self.0).is_ok())
    }
}

impl fmt::Debug for Challenge {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Challenge").field(&self.encoded()).finish()
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use kc_model::DomainName;

    use super::*;

    #[test]
    fn defaults_to_the_server_host_and_origin() {
        let server = Url::parse("https://login.example.com:8443/t/acme/realms/main").unwrap();
        let rp = RelyingParty::new(&WebAuthnPolicy::default(), &server).unwrap();
        assert_eq!(rp.id(), "login.example.com");
        assert!(rp.allows("https://login.example.com:8443"));
        assert!(!rp.allows("https://login.example.com"));
        assert!(!rp.allows("https://evil.example"));
        assert!(!rp.allows("not a url"));
    }

    #[test]
    fn policy_names_the_id_and_extra_origins() {
        let policy = WebAuthnPolicy {
            relying_party_id: Some(DomainName::parse("example.com").unwrap()),
            extra_origins: BTreeSet::from([Url::parse("https://app.example.com").unwrap()]),
            ..WebAuthnPolicy::default()
        };
        let rp =
            RelyingParty::new(&policy, &Url::parse("https://login.example.com").unwrap()).unwrap();
        assert_eq!(rp.id(), "example.com");
        assert!(rp.allows("https://app.example.com"));
        assert!(rp.allows("https://login.example.com"));
    }

    #[test]
    fn challenges_match_their_encoding_only() {
        let challenge = Challenge::generate().unwrap();
        let encoded = challenge.encoded();
        assert!(challenge.matches(&encoded));
        assert_eq!(Challenge::decode(&encoded).unwrap(), challenge);
        assert!(!Challenge::generate().unwrap().matches(&encoded));
        assert!(!challenge.matches("%%%"));
    }
}
