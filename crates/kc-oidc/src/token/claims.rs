use std::collections::BTreeSet;

use kc_model::vocabulary::claim;
use kc_model::{
    ClientIdentifier, ResourceId, ResourceName, ResourceScopeName, UserId, UserSessionId,
};
use serde::{Deserialize, Serialize};

use super::codec::TokenClaims;
use crate::binding::Confirmation;
use crate::claims::Claims;
use crate::restriction::AudienceRestriction;
use crate::vocabulary::token_type;

/// Claims the token structures set themselves; mappers cannot override them.
pub const RESERVED_CLAIMS: [&str; 18] = [
    claim::ISSUER,
    claim::AUDIENCE,
    claim::EXPIRES_AT,
    claim::ISSUED_AT,
    claim::NOT_BEFORE,
    claim::JWT_ID,
    claim::TYPE,
    claim::AUTHORIZED_PARTY,
    claim::CLIENT_ID,
    claim::SESSION_ID,
    claim::ACTOR,
    claim::MAY_ACT,
    claim::SCOPE,
    claim::NONCE,
    claim::ACCESS_TOKEN_HASH,
    claim::CODE_HASH,
    claim::CONFIRMATION,
    claim::AUTHORIZATION,
];

/// A JWT access token (RFC 9068). `sub` and every other claim come from mappers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccessToken {
    pub iss: String,
    #[serde(
        with = "super::audience",
        default,
        skip_serializing_if = "BTreeSet::is_empty"
    )]
    pub aud: BTreeSet<String>,
    pub exp: i64,
    pub iat: i64,
    pub jti: String,
    pub client_id: ClientIdentifier,
    /// Only with the Keycloak-compatible profile.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub azp: Option<ClientIdentifier>,
    /// Only with the Keycloak-compatible profile.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub typ: Option<TokenUse>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sid: Option<UserSessionId>,
    #[serde(default)]
    pub scope: String,
    /// Who acts for the subject: the impersonator, or the delegate of a token exchange.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub act: Option<Actor>,
    /// Who may act for the subject through token exchange.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub may_act: Option<MayAct>,
    /// The DPoP key the token is bound to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cnf: Option<Confirmation>,
    /// The permissions of a requesting party token.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authorization: Option<Authorization>,
    #[serde(flatten)]
    pub claims: Claims,
}

/// The `authorization` claim of a requesting party token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Authorization {
    pub permissions: Vec<GrantedPermission>,
}

/// Access a resource server granted to a resource: the resource, by id and when asked by name,
/// and the scopes granted, by name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrantedPermission {
    pub rsid: ResourceId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rsname: Option<ResourceName>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub scopes: BTreeSet<ResourceScopeName>,
}

/// The `act` claim (RFC 8693 section 4.1): who acts, and in `act` whom they act for in turn.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Actor {
    /// The issuer of `sub`, for actors who signed in elsewhere than the token's realm.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iss: Option<String>,
    pub sub: UserId,
    /// The client whose service account acts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_id: Option<ClientIdentifier>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub act: Option<Box<Actor>>,
}

/// The `may_act` claim (RFC 8693 section 4.4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MayAct {
    pub sub: UserId,
    /// The client whose service account may act.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_id: Option<ClientIdentifier>,
}

/// The `typ` claim of Keycloak-compatible access tokens.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TokenUse {
    Bearer,
}

impl TokenClaims for AccessToken {
    const TYPE: &'static str = token_type::ACCESS;
}

/// An OpenID Connect ID token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdToken {
    pub iss: String,
    pub sub: UserId,
    #[serde(with = "super::audience")]
    pub aud: BTreeSet<String>,
    pub exp: i64,
    pub iat: i64,
    pub jti: String,
    pub azp: ClientIdentifier,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sid: Option<UserSessionId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nonce: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub at_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub c_hash: Option<String>,
    #[serde(flatten)]
    pub claims: Claims,
}

impl TokenClaims for IdToken {
    const TYPE: &'static str = token_type::ID;
}

/// A refresh token; only this server reads it. `scope` is the scope of the original grant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RefreshToken {
    pub iss: String,
    pub sub: UserId,
    pub exp: i64,
    pub iat: i64,
    pub jti: String,
    /// The family of tokens this one continues: the `jti` of its first.
    #[serde(default)]
    pub fam: String,
    pub client_id: ClientIdentifier,
    pub sid: UserSessionId,
    pub scope: String,
    /// The `acr` of the authentication behind the original grant, which refreshed tokens keep.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acr: Option<String>,
    /// The original grant's restriction, which refreshed access tokens keep to or narrow.
    #[serde(flatten)]
    pub restriction: AudienceRestriction,
    /// The DPoP key a refresh has to prove possession of.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cnf: Option<Confirmation>,
}

impl TokenClaims for RefreshToken {
    const TYPE: &'static str = token_type::REFRESH;
}

/// `claims` without the reserved ones and `also`.
pub(crate) fn unreserved(claims: Claims, also: &[&str]) -> Claims {
    claims
        .into_iter()
        .filter(|(name, _)| {
            !RESERVED_CLAIMS.contains(&name.as_str()) && !also.contains(&name.as_str())
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use serde_json::Value;

    use super::*;

    #[test]
    fn mappers_cannot_set_reserved_claims() {
        let mapped: Claims = RESERVED_CLAIMS
            .iter()
            .chain(&[claim::SUBJECT, "team"])
            .map(|name| ((*name).to_owned(), Value::from("forged")))
            .collect();
        let kept = unreserved(mapped.clone(), &[]);
        assert_eq!(
            kept.keys().map(String::as_str).collect::<Vec<_>>(),
            [claim::SUBJECT, "team"]
        );
        let without_subject = unreserved(mapped, &[claim::SUBJECT]);
        assert_eq!(
            without_subject
                .keys()
                .map(String::as_str)
                .collect::<Vec<_>>(),
            ["team"]
        );
    }
}
