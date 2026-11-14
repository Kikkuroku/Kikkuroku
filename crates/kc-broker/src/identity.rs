use chrono::DateTime;
use kc_model::vocabulary::claim;
use kc_model::{
    Alias, BrokerSession, ClaimPath, ClaimType, Email, IdentityProvider, StringMap, Timestamp,
};
use kc_oidc::Claims;
use kc_oidc::vocabulary::separator::NAME_PARTS;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::tokens::ProviderTokens;

/// What an identity provider vouches for about a user.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrokeredIdentity {
    pub provider: Alias,
    /// `sub` at the provider: the identity's stable key.
    pub subject: String,
    /// The name the provider knows the user by (`preferred_username`).
    pub username: Option<String>,
    pub email: Option<Email>,
    /// The provider says it verified `email`.
    pub email_verified: bool,
    pub first_name: Option<String>,
    pub last_name: Option<String>,
    /// The provider's session (`sid`).
    pub session_id: Option<String>,
    /// Every claim the provider sent.
    pub claims: Claims,
    /// What the user session keeps for logging out at the provider.
    #[serde(default)]
    pub session_notes: StringMap,
    /// The tokens the provider issued, kept when it stores tokens; serializing the identity
    /// leaves them out.
    #[serde(skip)]
    pub tokens: Option<ProviderTokens>,
}

impl BrokeredIdentity {
    /// The identity `claims` describe; `None` without a `sub`. Without `given_name` and
    /// `family_name`, `name` is split at its first space. Malformed e-mails are left out.
    pub fn from_claims(provider: Alias, claims: Claims) -> Option<Self> {
        let text = |name: &str| text(&claims, name);
        let subject = text(claim::SUBJECT)?;
        let (first_name, last_name) = match (text(claim::GIVEN_NAME), text(claim::FAMILY_NAME)) {
            (None, None) => text(claim::NAME).map_or((None, None), |name| split_name(&name)),
            names => names,
        };
        Some(Self {
            provider,
            subject,
            username: text(claim::PREFERRED_USERNAME),
            email: text(claim::EMAIL).and_then(|email| Email::parse(&email).ok()),
            email_verified: claims
                .get(claim::EMAIL_VERIFIED)
                .cloned()
                .and_then(|value| kc_oidc::coerce(value, ClaimType::Boolean))
                .and_then(|value| value.as_bool())
                .unwrap_or_default(),
            first_name,
            last_name,
            session_id: text(claim::SESSION_ID),
            claims,
            session_notes: StringMap::new(),
            tokens: None,
        })
    }

    #[must_use]
    pub fn with_tokens(self, tokens: ProviderTokens) -> Self {
        Self {
            tokens: Some(tokens),
            ..self
        }
    }

    /// The identity as `provider` keeps it: without tokens unless it stores tokens.
    #[must_use]
    pub fn kept_by(self, provider: &IdentityProvider) -> Self {
        Self {
            tokens: self.tokens.filter(|_| provider.store_token),
            ..self
        }
    }

    /// The claim at `path`, nested objects followed.
    pub fn claim(&self, path: &ClaimPath) -> Option<&Value> {
        let (first, rest) = path.segments().split_first()?;
        rest.iter()
            .try_fold(self.claims.get(first)?, |value, segment| {
                value.get(segment.as_str())
            })
    }

    /// When the user authenticated at the provider, as its `auth_time` says.
    pub fn authenticated_at(&self) -> Option<Timestamp> {
        self.claims
            .get(claim::AUTH_TIME)
            .and_then(Value::as_i64)
            .and_then(|seconds| DateTime::from_timestamp(seconds, 0))
    }

    pub fn broker_session(&self) -> BrokerSession {
        BrokerSession {
            identity_provider: self.provider.clone(),
            session_id: self.session_id.clone(),
            subject: self.subject.clone(),
        }
    }
}

/// A non-empty string claim.
fn text(claims: &Claims, name: &str) -> Option<String> {
    claims
        .get(name)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
}

fn split_name(name: &str) -> (Option<String>, Option<String>) {
    match name.split_once(NAME_PARTS) {
        Some((first, last)) => (Some(first.to_owned()), Some(last.trim().to_owned())),
        None => (Some(name.to_owned()), None),
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn identity(claims: Value) -> Option<BrokeredIdentity> {
        let Value::Object(claims) = claims else {
            panic!("claims are an object")
        };
        BrokeredIdentity::from_claims("corp".parse().unwrap(), claims)
    }

    #[test]
    fn profile_claims_are_typed() {
        let identity = identity(json!({
            "sub": "u-1",
            "preferred_username": "Jane",
            "email": "Jane@Corp.example",
            "email_verified": "true",
            "given_name": "Jane",
            "family_name": "Doe",
            "sid": "s-1",
            "org": { "unit": "it" }
        }))
        .unwrap();
        assert_eq!(identity.subject, "u-1");
        assert_eq!(identity.username.as_deref(), Some("Jane"));
        assert_eq!(
            identity.email.as_ref().map(Email::as_str),
            Some("jane@corp.example")
        );
        assert!(identity.email_verified);
        assert_eq!(identity.last_name.as_deref(), Some("Doe"));
        assert_eq!(identity.broker_session().session_id.as_deref(), Some("s-1"));
        assert_eq!(
            identity.claim(&"org.unit".parse().unwrap()),
            Some(&json!("it"))
        );
        assert_eq!(identity.claim(&"org.missing".parse().unwrap()), None);
    }

    #[test]
    fn names_fall_back_to_the_full_name() {
        let identity =
            identity(json!({ "sub": "u-1", "name": "Jane van Doe", "email": "x" })).unwrap();
        assert_eq!(identity.first_name.as_deref(), Some("Jane"));
        assert_eq!(identity.last_name.as_deref(), Some("van Doe"));
        assert_eq!(identity.email, None);
        assert!(!identity.email_verified);
    }

    #[test]
    fn identities_need_a_subject() {
        assert_eq!(identity(json!({ "email": "jane@corp.example" })), None);
        assert_eq!(identity(json!({ "sub": " " })), None);
    }
}
