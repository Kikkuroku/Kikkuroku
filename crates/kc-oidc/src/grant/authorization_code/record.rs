use std::collections::BTreeSet;

use kc_crypto::{hash_secret, random_token};
use kc_model::{
    ClientId, RealmContext, ResourceIndicator, Secret, SingleUseEntry, Timestamp, UserSessionId,
};
use kc_storage::TenantTransaction;
use serde::{Deserialize, Serialize};
use url::Url;

use crate::error::{OAuthResult, Reason};
use crate::single_use;
use crate::vocabulary::{AUTHORIZATION_CODE_BYTES, single_use as namespace};

/// What an authorization code stands for; kept as a single-use entry until it is exchanged.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorizationCode {
    pub client_id: ClientId,
    pub user_session_id: UserSessionId,
    pub redirect_uri: Url,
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
