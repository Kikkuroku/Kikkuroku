mod authorization;
mod decision;
mod grant;

use std::collections::BTreeSet;
use std::fmt;

use kc_crypto::{hash_secret, random_bytes};
use kc_model::{
    ClientId, REDACTED, Realm, ResourceIndicator, SingleUseEntry, Timestamp, UserSessionId,
};
use kc_storage::TenantTransaction;
use serde::{Deserialize, Serialize};

use crate::error::{OAuthResult, Reason};
use crate::single_use;
use crate::vocabulary::{single_use as namespace, user_code as code_format};

pub use self::authorization::{authorize_device, pending_device};
pub use self::decision::decide_device;
pub use self::grant::DeviceCodeGrant;

/// The response of the device authorization endpoint (RFC 8628 section 3.2). `Debug` redacts
/// the codes and the URI holding the user code.
#[derive(Clone, PartialEq, Eq, Serialize)]
pub struct DeviceAuthorization {
    pub device_code: String,
    pub user_code: String,
    pub verification_uri: String,
    pub verification_uri_complete: String,
    pub expires_in: i64,
    pub interval: u64,
}

impl fmt::Debug for DeviceAuthorization {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeviceAuthorization")
            .field("device_code", &REDACTED)
            .field("user_code", &REDACTED)
            .field("verification_uri", &self.verification_uri)
            .field("verification_uri_complete", &REDACTED)
            .field("expires_in", &self.expires_in)
            .field("interval", &self.interval)
            .finish()
    }
}

/// A device waiting for, or granted, the user's approval.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingDevice {
    pub client_id: ClientId,
    pub scope: Option<String>,
    pub status: DeviceStatus,
    /// When the device last polled while the user had not decided yet.
    pub polled_at: Option<Timestamp>,
    /// The resources the device authorization request asked for.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub resources: BTreeSet<ResourceIndicator>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum DeviceStatus {
    Pending,
    Approved { user_session_id: UserSessionId },
    Denied,
}

pub(super) const QUERY_START: &str = "?";

pub(super) async fn realm_scopes_of(
    tx: &dyn TenantTransaction,
    realm: &Realm,
) -> OAuthResult<Vec<kc_model::ClientScope>> {
    Ok(tx.client_scopes().list(realm.context()).await?)
}

pub(super) async fn device_key_for(
    tx: &dyn TenantTransaction,
    realm: &Realm,
    typed_user_code: &str,
    now: Timestamp,
) -> OAuthResult<Option<String>> {
    Ok(tx
        .single_use()
        .get(realm.context(), &user_key(&normalize(typed_user_code)), now)
        .await?
        .and_then(|entry| entry.value.get(namespace::RECORD).cloned()))
}

pub(super) fn record_of(entry: &SingleUseEntry) -> Option<PendingDevice> {
    entry
        .value
        .get(namespace::RECORD)
        .and_then(|record| serde_json::from_str(record).ok())
}

pub(super) fn device_key(device_code: &str) -> String {
    single_use::key(namespace::DEVICE_CODE, &[hash_secret(device_code).as_phc()])
}

pub(super) fn user_key(normalized_user_code: &str) -> String {
    single_use::key(namespace::USER_CODE, &[normalized_user_code])
}

/// A random user code drawn without modulo bias.
pub(super) fn new_user_code() -> OAuthResult<String> {
    let code: String = random_bytes(code_format::RANDOM_BYTES)?
        .into_iter()
        .filter(|byte| *byte < code_format::UNBIASED_LIMIT)
        .take(code_format::LENGTH)
        .filter_map(|byte| {
            usize::from(byte)
                .checked_rem(code_format::ALPHABET.len())
                .and_then(|index| code_format::ALPHABET.get(index))
                .map(|&letter| char::from(letter))
        })
        .collect();
    if code.len() == code_format::LENGTH {
        Ok(code)
    } else {
        Err(Reason::Internal.into())
    }
}

/// The code as typed: upper case, without separators and spaces.
pub(super) fn normalize(typed: &str) -> String {
    typed
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|c| c.to_ascii_uppercase())
        .collect()
}

/// The code as shown: two halves joined by the separator.
pub(super) fn display(code: &str) -> String {
    code.split_at_checked(code.len() / 2).map_or_else(
        || code.to_owned(),
        |(first, second)| [first, &code_format::SEPARATOR.to_string(), second].concat(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn user_codes_use_the_alphabet_and_survive_retyping() {
        let code = new_user_code().unwrap();
        assert_eq!(code.len(), code_format::LENGTH);
        assert!(
            code.bytes()
                .all(|byte| code_format::ALPHABET.contains(&byte))
        );
        let shown = display(&code);
        assert_eq!(normalize(&shown.to_lowercase()), code);
    }

    #[test]
    fn debug_redacts_the_codes() {
        const DEVICE_CODE: &str = "device-code-value";
        const USER_CODE: &str = "WDJB-MJHT";
        let authorization = DeviceAuthorization {
            device_code: DEVICE_CODE.to_owned(),
            user_code: USER_CODE.to_owned(),
            verification_uri: "https://auth.example/device".to_owned(),
            verification_uri_complete: format!("https://auth.example/device?user_code={USER_CODE}"),
            expires_in: 600,
            interval: 5,
        };
        let shown = format!("{authorization:?}");
        assert!(
            !shown.contains(DEVICE_CODE) && !shown.contains(USER_CODE),
            "{shown}"
        );
    }
}
