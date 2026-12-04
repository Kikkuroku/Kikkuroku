use std::collections::BTreeSet;

use kc_crypto::{hash_secret, random_token};
use kc_model::{
    ClientId, ClientScopeId, RealmContext, RedirectUriSource, ResourceIndicator, Secret,
    SingleUseEntry, Timestamp, UserSessionId,
};
use kc_storage::TenantTransaction;
use serde::{Deserialize, Serialize};
use url::Url;

use crate::error::{OAuthResult, Reason};
use crate::single_use;
use crate::vocabulary::{AUTHORIZATION_CODE_BYTES, param, single_use as namespace};

/// What an authorization code stands for; kept as a single-use entry until it is exchanged.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorizationCode {
    pub client_id: ClientId,
    pub user_session_id: UserSessionId,
    pub redirect_uri: Url,
    #[serde(default)]
    pub redirect_uri_source: RedirectUriSource,
    /// `openid` was requested.
    pub openid: bool,
    pub nonce: Option<String>,
    /// PKCE `S256` challenge.
    pub code_challenge: Option<String>,
    pub acr: Option<String>,
    /// The DPoP key the token request has to prove possession of.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dpop_jkt: Option<String>,
    /// The resources the authorization request asked for.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub resources: BTreeSet<ResourceIndicator>,
    /// The client scopes the authorization granted, which the code's tokens keep to. A code
    /// without them, of an instance that did not record them yet, stands for the scopes of its
    /// client session.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scopes: Option<BTreeSet<ClientScopeId>>,
}

impl AuthorizationCode {
    /// Stores the record until `expires_at` and returns the code to hand to the client. Only
    /// a hash of the code is stored.
    pub async fn store(
        &self,
        tx: &dyn TenantTransaction,
        realm: RealmContext,
        expires_at: Timestamp,
        now: Timestamp,
    ) -> OAuthResult<Secret> {
        let code = random_token(AUTHORIZATION_CODE_BYTES)?;
        let record = serde_json::to_string(self).map_err(|_| Reason::Internal)?;
        let entry = SingleUseEntry::new(realm, entry_key(code.expose()), expires_at)
            .with(namespace::RECORD, record);
        if tx.single_use().put_if_absent(entry, now).await? {
            Ok(code)
        } else {
            Err(Reason::Internal.into())
        }
    }

    pub(super) async fn redeem(
        tx: &dyn TenantTransaction,
        realm: RealmContext,
        code: &str,
        now: Timestamp,
    ) -> OAuthResult<Option<Self>> {
        Ok(tx
            .single_use()
            .take(realm, &entry_key(code), now)
            .await?
            .and_then(|entry| {
                entry
                    .value
                    .get(namespace::RECORD)
                    .and_then(|record| serde_json::from_str(record).ok())
            }))
    }
}

fn entry_key(code: &str) -> String {
    single_use::key(namespace::AUTHORIZATION_CODE, &[hash_secret(code).as_phc()])
}

/// The token request names the code's redirect URI when the authorization request did, and
/// may when it did not (RFC 6749 section 4.1.3); compared as parsed URLs.
pub(super) fn check_redirect_uri(code: &AuthorizationCode, given: Option<&str>) -> OAuthResult<()> {
    match (given, code.redirect_uri_source) {
        (Some(raw), _) => (Url::parse(raw).ok().as_ref() == Some(&code.redirect_uri))
            .then_some(())
            .ok_or_else(|| Reason::RedirectUriMismatch.into()),
        (None, RedirectUriSource::Registered) => Ok(()),
        (None, RedirectUriSource::Requested) => {
            Err(Reason::MissingParameter(param::REDIRECT_URI).into())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const REDIRECT_URI: &str = "https://app.example/cb";

    fn code(source: RedirectUriSource) -> AuthorizationCode {
        AuthorizationCode {
            client_id: ClientId::generate(),
            user_session_id: UserSessionId::generate(),
            redirect_uri: Url::parse(REDIRECT_URI).unwrap(),
            redirect_uri_source: source,
            openid: true,
            nonce: None,
            code_challenge: None,
            acr: None,
            dpop_jkt: None,
            resources: BTreeSet::new(),
            scopes: None,
        }
    }

    fn reason(result: OAuthResult<()>) -> Reason {
        result.unwrap_err().reason().clone()
    }

    #[test]
    fn a_requested_redirect_uri_is_named_again() {
        let requested = code(RedirectUriSource::Requested);
        assert!(check_redirect_uri(&requested, Some(REDIRECT_URI)).is_ok());
        assert!(
            check_redirect_uri(&requested, Some("https://APP.example/cb")).is_ok(),
            "the same URL, written otherwise"
        );
        assert_eq!(
            reason(check_redirect_uri(&requested, None)),
            Reason::MissingParameter(param::REDIRECT_URI)
        );
        assert_eq!(
            reason(check_redirect_uri(
                &requested,
                Some("https://app.example/other")
            )),
            Reason::RedirectUriMismatch
        );
    }

    #[test]
    fn a_registered_stand_in_may_go_unnamed() {
        let registered = code(RedirectUriSource::Registered);
        assert!(check_redirect_uri(&registered, None).is_ok());
        assert!(check_redirect_uri(&registered, Some(REDIRECT_URI)).is_ok());
        assert_eq!(
            reason(check_redirect_uri(&registered, Some("not a url"))),
            Reason::RedirectUriMismatch
        );
    }
}
