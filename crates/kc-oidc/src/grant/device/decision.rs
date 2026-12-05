use kc_core::client_session_expiry;
use kc_model::{ClientSession, Realm, SingleUseEntry, Timestamp, UserSession};
use kc_storage::TenantTransaction;

use crate::error::{OAuthResult, Reason};
use crate::scope::{GrantedScopes, ScopeRequest};
use crate::vocabulary::single_use as namespace;

use super::{DeviceStatus, PendingDevice, normalize, realm_scopes_of, record_of, user_key};

/// Records the user's decision for the device a user code names. Approval creates the
/// device client's part of `session`. Returns `false` when the code is unknown or used.
pub async fn decide_device(
    tx: &dyn TenantTransaction,
    realm: &Realm,
    typed_user_code: &str,
    session: Option<&UserSession>,
    now: Timestamp,
) -> OAuthResult<bool> {
    let context = realm.context();
    let normalized = normalize(typed_user_code);
    let Some(link) = tx
        .single_use()
        .take(context, &user_key(&normalized), now)
        .await?
    else {
        return Ok(false);
    };
    let Some(device_key) = link.value.get(namespace::RECORD).cloned() else {
        return Ok(false);
    };
    let Some(entry) = tx.single_use().take(context, &device_key, now).await? else {
        return Ok(false);
    };
    let Some(record) = record_of(&entry).filter(|record| record.status == DeviceStatus::Pending)
    else {
        return Ok(false);
    };
    let status = match session {
        Some(session) => {
            let client = tx
                .clients()
                .get(context, record.client_id)
                .await?
                .ok_or(Reason::UnknownClient)?;
            let scopes = GrantedScopes::grant(
                &client,
                realm_scopes_of(tx, realm).await?,
                &ScopeRequest::parse(record.scope.as_deref()),
            )?;
            let refresh_tokens = tx
                .client_sessions()
                .get(context, session.id, client.id, now)
                .await?
                .map(|kept| kept.refresh_tokens)
                .unwrap_or_default();
            tx.client_sessions()
                .put(ClientSession {
                    scopes: scopes.ids(),
                    refresh_tokens,
                    ..ClientSession::new(
                        session,
                        client.id,
                        now,
                        client_session_expiry(&realm.sessions, session, now, now),
                    )
                })
                .await?;
            DeviceStatus::Approved {
                user_session_id: session.id,
            }
        }
        None => DeviceStatus::Denied,
    };
    let decided = PendingDevice { status, ..record };
    let value = serde_json::to_string(&decided).map_err(|_| Reason::Internal)?;
    tx.single_use()
        .put_if_absent(
            SingleUseEntry::new(context, device_key, entry.expires_at)
                .with(namespace::RECORD, value),
            now,
        )
        .await?;
    Ok(true)
}
