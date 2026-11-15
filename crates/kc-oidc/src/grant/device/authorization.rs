use chrono::TimeDelta;
use kc_crypto::random_token;
use kc_model::{Client, GrantType, Realm, SaturatingTime, SingleUseEntry, Timestamp};
use kc_storage::TenantTransaction;

use crate::error::{OAuthError, OAuthResult, Reason};
use crate::params::Params;
use crate::restriction::{self, requested_resources};
use crate::scope::{GrantedScopes, ScopeRequest};
use crate::vocabulary::{DEVICE_CODE_BYTES, param, single_use as namespace};

use super::{
    DeviceAuthorization, DeviceStatus, PendingDevice, QUERY_START, device_key, device_key_for,
    display, new_user_code, realm_scopes_of, record_of, user_key,
};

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
    let expires_at = now.saturating_add(lifespan);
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
