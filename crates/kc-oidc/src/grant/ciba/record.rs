use kc_crypto::hash_secret;
use kc_model::{ClientId, RealmContext, SingleUseEntry, Timestamp, UserId, UserSessionId};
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
pub(super) fn callback_entry(
    realm: RealmContext,
    token: &str,
    request_key: &str,
    expires_at: Timestamp,
) -> SingleUseEntry {
    SingleUseEntry::new(realm, callback_key(token), expires_at).with(namespace::RECORD, request_key)
}
