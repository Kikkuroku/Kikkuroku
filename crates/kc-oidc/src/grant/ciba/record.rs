use kc_crypto::hash_secret;
use kc_model::{ClientId, RealmContext, SingleUseEntry, Timestamp, UserId, UserSessionId};
use kc_storage::TenantTransaction;
use serde::{Deserialize, Serialize};

use super::ping::Ping;
use crate::error::{OAuthResult, Reason};
use crate::single_use;
use crate::vocabulary::single_use as namespace;

/// A backchannel authentication request waiting for, or given, the user's decision. Stored
/// under the hash of its `auth_req_id`; a second entry under the hash of the callback token
/// names it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct PendingAuthentication {
    pub(super) client_id: ClientId,
    pub(super) user_id: UserId,
    pub(super) scope: String,
    pub(super) status: AuthenticationStatus,
    /// When the client last polled while the user had not decided yet.
    pub(super) polled_at: Option<Timestamp>,
    /// Sent once the user decided, for a client in the ping mode.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) ping: Option<Ping>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub(super) enum AuthenticationStatus {
    Pending,
    Approved { user_session_id: UserSessionId },
    Denied,
}

impl PendingAuthentication {
    /// The entry holding the record under `key` until `expires_at`.
    pub(super) fn entry(
        &self,
        realm: RealmContext,
        key: String,
        expires_at: Timestamp,
    ) -> OAuthResult<SingleUseEntry> {
        let value = serde_json::to_string(self).map_err(|_| Reason::Internal)?;
        Ok(SingleUseEntry::new(realm, key, expires_at).with(namespace::RECORD, value))
    }

    pub(super) fn of(entry: &SingleUseEntry) -> Option<Self> {
        entry
            .value
            .get(namespace::RECORD)
            .and_then(|record| serde_json::from_str(record).ok())
    }

    /// Stores the record under `key` with the entry of its callback `token`, both until
    /// `expires_at`, unless its client already has a request pending for its user.
    pub(super) async fn store(
        &self,
        tx: &dyn TenantTransaction,
        realm: RealmContext,
        (key, token): (String, &str),
        expires_at: Timestamp,
        now: Timestamp,
    ) -> OAuthResult<()> {
        let single_use = tx.single_use();
        let only = single_use
            .put_if_absent(
                SingleUseEntry::new(realm, self.pending_key(), expires_at),
                now,
            )
            .await?;
        if !only {
            return Err(Reason::AuthenticationRequestPending.into());
        }
        let fresh = single_use
            .put_if_absent(callback_entry(realm, token, &key, expires_at), now)
            .await?
            && single_use
                .put_if_absent(self.entry(realm, key, expires_at)?, now)
                .await?;
        if fresh {
            Ok(())
        } else {
            Err(Reason::Internal.into())
        }
    }

    /// The key of the entry that stands for the one request the record's client has pending
    /// for its user.
    pub(super) fn pending_key(&self) -> String {
        pending_key(self.client_id, self.user_id)
    }
}

fn pending_key(client: ClientId, user: UserId) -> String {
    single_use::key(
        namespace::BACKCHANNEL_PENDING,
        &[&client.to_string(), &user.to_string()],
    )
}

/// Ends the wait of the request stored under `request_key` for its user's decision, so its
/// client may ask that user again; a no-op for a request that is not waiting.
pub(super) async fn end_wait(
    tx: &dyn TenantTransaction,
    realm: RealmContext,
    request_key: &str,
    now: Timestamp,
) -> OAuthResult<()> {
    let waiting = tx
        .single_use()
        .get(realm, request_key, now)
        .await?
        .as_ref()
        .and_then(PendingAuthentication::of)
        .filter(|record| record.status == AuthenticationStatus::Pending);
    if let Some(record) = waiting {
        tx.single_use()
            .take(realm, &record.pending_key(), now)
            .await?;
    }
    Ok(())
}

pub(super) fn request_key(auth_req_id: &str) -> String {
    single_use::key(
        namespace::BACKCHANNEL_REQUEST,
        &[hash_secret(auth_req_id).as_phc()],
    )
}

pub(super) fn callback_key(token: &str) -> String {
    single_use::key(
        namespace::BACKCHANNEL_CALLBACK,
        &[hash_secret(token).as_phc()],
    )
}

/// The entry under the callback token's key: the key of the request it decides.
fn callback_entry(
    realm: RealmContext,
    token: &str,
    request_key: &str,
    expires_at: Timestamp,
) -> SingleUseEntry {
    SingleUseEntry::new(realm, callback_key(token), expires_at).with(namespace::RECORD, request_key)
}
