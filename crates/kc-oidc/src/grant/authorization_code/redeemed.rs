use chrono::TimeDelta;
use kc_crypto::hash_secret;
use kc_model::time::SaturatingTime;
use kc_model::{ClientId, ClientSession, RealmContext, SingleUseEntry, Timestamp, UserSessionId};
use kc_storage::TenantTransaction;
use serde::{Deserialize, Serialize};

use crate::error::{OAuthResult, Reason};
use crate::single_use;
use crate::vocabulary::single_use as namespace;

/// The refresh token family a redeemed authorization code started, kept as a single-use entry
/// for a code's lifespan after its redemption: presented again, the code revokes the family
/// (RFC 6749 section 4.1.2, RFC 9700 section 4.5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct Redeemed {
    pub(super) user_session_id: UserSessionId,
    pub(super) client_id: ClientId,
    pub(super) family: String,
}

impl Redeemed {
    pub(super) async fn record(
        &self,
        tx: &dyn TenantTransaction,
        realm: RealmContext,
        code: &str,
        lifespan: TimeDelta,
        now: Timestamp,
    ) -> OAuthResult<()> {
        let record = serde_json::to_string(self).map_err(|_| Reason::Internal)?;
        let entry = SingleUseEntry::new(realm, key(code), now.saturating_add(lifespan))
            .with(namespace::RECORD, record);
        tx.single_use().put_if_absent(entry, now).await?;
        Ok(())
    }

    /// Revokes the family the redeemed `code` started for `client`; whether it was redeemed.
    pub(super) async fn revoke(
        tx: &dyn TenantTransaction,
        realm: RealmContext,
        code: &str,
        client: ClientId,
        now: Timestamp,
    ) -> OAuthResult<bool> {
        let redeemed = tx
            .single_use()
            .take(realm, &key(code), now)
            .await?
            .and_then(|entry| {
                entry
                    .value
                    .get(namespace::RECORD)
                    .and_then(|record| serde_json::from_str::<Self>(record).ok())
            })
            .filter(|redeemed| redeemed.client_id == client);
        let Some(redeemed) = redeemed else {
            return Ok(false);
        };
        let session = tx
            .client_sessions()
            .get(realm, redeemed.user_session_id, client, now)
            .await?;
        if let Some(session) = session {
            let refresh_tokens = session.refresh_tokens.clone().without(&redeemed.family);
            tx.client_sessions()
                .put(ClientSession {
                    refresh_tokens,
                    ..session
                })
                .await?;
        }
        Ok(true)
    }
}

fn key(code: &str) -> String {
    single_use::key(namespace::REDEEMED_CODE, &[hash_secret(code).as_phc()])
}
