use std::collections::BTreeSet;
use std::fmt;

use async_trait::async_trait;
use chrono::TimeDelta;
use kc_core::client_session_expiry;
use kc_crypto::{hash_secret, random_bytes, random_token};
use kc_model::{
    Client, ClientId, ClientSession, GrantType, REDACTED, Realm, ResourceIndicator, SingleUseEntry,
    Timestamp, UserSession, UserSessionId,
};
use kc_storage::TenantTransaction;
use serde::{Deserialize, Serialize};

use super::pipeline::{SessionTokens, active_user, realm_scopes};
use super::{Grant, GrantContext};
use crate::error::{OAuthError, OAuthResult, Reason};
use crate::issue::TokenResponse;
use crate::params::Params;
use crate::restriction::{self, AudienceRestriction, requested_resources};
use crate::scope::{GrantedScopes, ScopeRequest};
use crate::single_use;
use crate::vocabulary::{
    DEVICE_CODE_BYTES, param, single_use as namespace, user_code as code_format,
};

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

/// Starts a device authorization for `client`; the user approves it on `verification_uri`.
pub async fn authorize_device(
    tx: &dyn TenantTransaction,
    realm: &Realm,
    client: &Client,
    params: &Params,
    verification_uri: &str,
    now: Timestamp,
) -> OAuthResult<DeviceAuthorization> {
    let allowed = client
        .oidc()
        .is_some_and(|settings| settings.grant_types.contains(&GrantType::DeviceCode));
    if !allowed {
        return Err(Reason::GrantTypeNotAllowed.into());
    }
    let scope = params.get(param::SCOPE);
    GrantedScopes::grant(
        client,
        realm_scopes_of(tx, realm).await?,
        &ScopeRequest::parse(scope),
    )?;
    let resources = requested_resources(params)?;
    restriction::allowed(client, &resources)?;
    let policy = &realm.oauth.device;
    let lifespan = TimeDelta::from_std(policy.code_lifespan)
        .map_err(|_| OAuthError::from(Reason::Internal))?;
    let expires_at = now + lifespan;
    let device_code = random_token(DEVICE_CODE_BYTES)?.expose().to_owned();
    let user_code = new_user_code()?;
    let record = PendingDevice {
        client_id: client.id,
        scope: scope.map(str::to_owned),
        status: DeviceStatus::Pending,
        polled_at: None,
        resources,
    };
    let context = realm.context();
    let stored = |key: String, value: String| {
        SingleUseEntry::new(context, key, expires_at).with(namespace::RECORD, value)
    };
    let record = serde_json::to_string(&record).map_err(|_| Reason::Internal)?;
    let device_key = device_key(&device_code);
    let fresh = tx
        .single_use()
        .put_if_absent(stored(device_key.clone(), record), now)
        .await?
        && tx
            .single_use()
            .put_if_absent(stored(user_key(&user_code), device_key), now)
            .await?;
    if !fresh {
        return Err(Reason::Internal.into());
    }
    let complete = url::form_urlencoded::Serializer::new(String::new())
        .append_pair(param::USER_CODE, &user_code)
        .finish();
    Ok(DeviceAuthorization {
        verification_uri_complete: [verification_uri, QUERY_START, &complete].concat(),
        verification_uri: verification_uri.to_owned(),
        device_code,
        user_code: display(&user_code),
        expires_in: lifespan.num_seconds(),
        interval: policy.polling_interval.as_secs(),
    })
}

const QUERY_START: &str = "?";

/// The pending device a user code (as typed by the user) names.
pub async fn pending_device(
    tx: &dyn TenantTransaction,
    realm: &Realm,
    typed_user_code: &str,
    now: Timestamp,
) -> OAuthResult<Option<PendingDevice>> {
    let Some(device_key) = device_key_for(tx, realm, typed_user_code, now).await? else {
        return Ok(None);
    };
    Ok(tx
        .single_use()
        .get(realm.context(), &device_key, now)
        .await?
        .and_then(|entry| record_of(&entry))
        .filter(|record| record.status == DeviceStatus::Pending))
}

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
            tx.client_sessions()
                .put(ClientSession {
                    scopes: scopes.ids(),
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

/// Polling with a device code (RFC 8628 section 3.4): pending until the user decides, then
/// tokens of the approving session once.
#[derive(Debug, Clone, Copy, Default)]
pub struct DeviceCodeGrant;

#[async_trait]
impl Grant for DeviceCodeGrant {
    fn grant_type(&self) -> GrantType {
        GrantType::DeviceCode
    }

    async fn exchange(
        &self,
        ctx: &GrantContext<'_>,
        params: &Params,
    ) -> OAuthResult<TokenResponse> {
        let now = ctx.issuer.now;
        let context = ctx.realm.context();
        let key = device_key(params.require(param::DEVICE_CODE)?);
        let entry = ctx
            .tx
            .single_use()
            .take(context, &key, now)
            .await?
            .ok_or(Reason::ExpiredDeviceCode)?;
        let record = record_of(&entry).ok_or(Reason::ExpiredDeviceCode)?;
        if record.client_id != ctx.client.id {
            return Err(Reason::DeviceClientMismatch.into());
        }
        let user_session_id = match record.status {
            DeviceStatus::Pending => {
                return Err(pending(ctx, entry, record).await?.into());
            }
            DeviceStatus::Denied => return Err(Reason::AccessDenied.into()),
            DeviceStatus::Approved { user_session_id } => user_session_id,
        };
        let granted = AudienceRestriction::of_resources(record.resources);
        let restriction = granted.narrowed(requested_resources(params)?, ctx.client)?;
        let session = ctx
            .tx
            .user_sessions()
            .get(context, user_session_id, now)
            .await?
            .ok_or(Reason::SessionExpired)?;
        let user = active_user(ctx, session.user_id, None).await?;
        let client_session = ctx
            .tx
            .client_sessions()
            .get(context, session.id, ctx.client.id, now)
            .await?
            .ok_or(Reason::SessionExpired)?;
        let request = ScopeRequest::parse(record.scope.as_deref());
        let scopes = GrantedScopes::restore(
            request.openid(),
            &client_session.scopes,
            realm_scopes(ctx).await?,
        );
        SessionTokens {
            user: &user,
            session: &session,
            client_session,
            refresh_scope: scopes.scope_claim(),
            scopes: &scopes,
            acr: None,
            nonce: None,
            restriction,
            refresh_restriction: granted,
        }
        .issue(ctx)
        .await
    }
}

/// Records the poll of a pending device and tells whether it came too early.
async fn pending(
    ctx: &GrantContext<'_>,
    entry: SingleUseEntry,
    record: PendingDevice,
) -> OAuthResult<Reason> {
    let now = ctx.issuer.now;
    let interval = TimeDelta::from_std(ctx.realm.oauth.device.polling_interval)
        .map_err(|_| OAuthError::from(Reason::Internal))?;
    let early = record
        .polled_at
        .is_some_and(|polled_at| now - polled_at < interval);
    let polled = PendingDevice {
        polled_at: Some(now),
        ..record
    };
    let value = serde_json::to_string(&polled).map_err(|_| Reason::Internal)?;
    ctx.tx
        .single_use()
        .put_if_absent(entry.with(namespace::RECORD, value), now)
        .await?;
    Ok(if early {
        Reason::SlowDown
    } else {
        Reason::AuthorizationPending
    })
}

async fn realm_scopes_of(
    tx: &dyn TenantTransaction,
    realm: &Realm,
) -> OAuthResult<Vec<kc_model::ClientScope>> {
    Ok(tx.client_scopes().list(realm.context()).await?)
}

async fn device_key_for(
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

fn record_of(entry: &SingleUseEntry) -> Option<PendingDevice> {
    entry
        .value
        .get(namespace::RECORD)
        .and_then(|record| serde_json::from_str(record).ok())
}

fn device_key(device_code: &str) -> String {
    single_use::key(namespace::DEVICE_CODE, &[hash_secret(device_code).as_phc()])
}

fn user_key(normalized_user_code: &str) -> String {
    single_use::key(namespace::USER_CODE, &[normalized_user_code])
}

/// A random user code drawn without modulo bias.
fn new_user_code() -> OAuthResult<String> {
    let code: String = random_bytes(code_format::RANDOM_BYTES)?
        .into_iter()
        .filter(|byte| *byte < code_format::UNBIASED_LIMIT)
        .take(code_format::LENGTH)
        .map(|byte| {
            char::from(code_format::ALPHABET[usize::from(byte) % code_format::ALPHABET.len()])
        })
        .collect();
    if code.len() == code_format::LENGTH {
        Ok(code)
    } else {
        Err(Reason::Internal.into())
    }
}

/// The code as typed: upper case, without separators and spaces.
fn normalize(typed: &str) -> String {
    typed
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|c| c.to_ascii_uppercase())
        .collect()
}

/// The code as shown: two halves joined by the separator.
fn display(code: &str) -> String {
    let (first, second) = code.split_at(code.len() / 2);
    [first, &code_format::SEPARATOR.to_string(), second].concat()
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
