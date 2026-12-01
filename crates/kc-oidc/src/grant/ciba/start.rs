use std::fmt;

use crate::grant::set_up::set_up;
use chrono::TimeDelta;
use kc_crypto::random_token;
use kc_model::realm::CibaDeliveryMode;
use kc_model::{
    Client, Email, GrantType, REDACTED, Realm, SaturatingTime, Timestamp, User, Username,
};
use kc_storage::TenantTransaction;
use serde::Serialize;

use super::channel::{ChannelRequest, Consent};
use super::ping::Ping;
use super::record::{
    AuthenticationStatus, PendingAuthentication, callback_entry, callback_key, request_key,
};
use super::request::BackchannelRequest;
use crate::error::{OAuthResult, Reason};
use crate::params::Params;
use crate::scope::{GrantedScopes, ScopeRequest};
use crate::vocabulary::ciba;

/// The response of the backchannel authentication endpoint (CIBA section 7.3). `Debug` redacts
/// the `auth_req_id`.
#[derive(Clone, PartialEq, Eq, Serialize)]
pub struct BackchannelAuthentication {
    pub auth_req_id: String,
    pub expires_in: i64,
    pub interval: u64,
}

impl fmt::Debug for BackchannelAuthentication {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BackchannelAuthentication")
            .field("auth_req_id", &REDACTED)
            .field("expires_in", &self.expires_in)
            .field("interval", &self.interval)
            .finish()
    }
}

/// A stored backchannel authentication request: the answer for the client and what the user's
/// authentication device is told.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StartedAuthentication {
    pub response: BackchannelAuthentication,
    pub channel: ChannelRequest,
}

impl StartedAuthentication {
    /// Removes the request again, for an authentication device that could not be told about it.
    pub async fn withdraw(
        &self,
        tx: &dyn TenantTransaction,
        realm: &Realm,
        now: Timestamp,
    ) -> OAuthResult<()> {
        let context = realm.context();
        let single_use = tx.single_use();
        single_use
            .take(context, &request_key(&self.response.auth_req_id), now)
            .await?;
        single_use
            .take(context, &callback_key(self.channel.token.expose()), now)
            .await?;
        Ok(())
    }
}

/// Stores a backchannel authentication request (CIBA section 7.1) of `client` for the enabled
/// user its `login_hint` names by username or, where the realm allows logging in with it,
/// e-mail. The request expires after the realm's CIBA `expires_in`, or after the shorter
/// `requested_expiry`. The client must be confidential and have the CIBA grant. In the ping
/// mode (the client's, else the realm's) the client sends a `client_notification_token` and
/// has a notification endpoint; in the poll mode it sends none. The authentication device
/// answers at `callback_uri`.
pub async fn start_authentication(
    tx: &dyn TenantTransaction,
    realm: &Realm,
    client: &Client,
    params: &Params,
    callback_uri: &str,
    now: Timestamp,
) -> OAuthResult<StartedAuthentication> {
    let allowed = client
        .oidc()
        .is_some_and(|settings| settings.grant_types.contains(&GrantType::Ciba));
    if !allowed {
        return Err(Reason::GrantTypeNotAllowed.into());
    }
    if client.is_public() {
        return Err(Reason::PublicClientBackchannel.into());
    }
    let policy = &realm.oauth.ciba;
    let request = BackchannelRequest::parse(params)?;
    let ciba = client.oidc().map(|settings| &settings.ciba);
    let mode = ciba
        .and_then(|ciba| ciba.delivery_mode)
        .unwrap_or(policy.delivery_mode);
    let notification = match (mode, request.notification_token) {
        (CibaDeliveryMode::Poll, None) => None,
        (CibaDeliveryMode::Poll, Some(_)) => return Err(Reason::NotificationTokenInPollMode.into()),
        (CibaDeliveryMode::Ping, None) => return Err(Reason::NotificationTokenRequired.into()),
        (CibaDeliveryMode::Ping, Some(token)) => Some((
            ciba.and_then(|ciba| ciba.notification_endpoint.clone())
                .ok_or(Reason::NotificationEndpointMissing)?,
            token,
        )),
    };
    let context = realm.context();
    let scopes = GrantedScopes::grant(
        client,
        tx.client_scopes().list(context).await?,
        &ScopeRequest::parse(Some(&request.scope)),
    )?;
    let user = hinted_user(tx, realm, &request.login_hint)
        .await?
        .ok_or(Reason::UnknownUser)?;
    let lifespan = request
        .requested_expiry
        .map_or(policy.expires_in, |requested| {
            requested.min(policy.expires_in)
        });
    let expires_in = TimeDelta::from_std(lifespan).map_err(|_| Reason::Internal)?;
    let expires_at = now.saturating_add(expires_in);
    let auth_req_id = random_token(ciba::AUTH_REQ_ID_BYTES)?;
    let token = random_token(ciba::CALLBACK_TOKEN_BYTES)?;
    let key = request_key(auth_req_id.expose());
    let record = PendingAuthentication {
        client_id: client.id,
        user_id: user.id,
        scope: request.scope,
        status: AuthenticationStatus::Pending,
        polled_at: None,
        ping: notification.map(|(endpoint, token)| Ping {
            endpoint,
            token,
            auth_req_id: auth_req_id.expose().to_owned(),
        }),
    };
    let fresh = tx
        .single_use()
        .put_if_absent(record.entry(context, key.clone(), expires_at)?, now)
        .await?
        && tx
            .single_use()
            .put_if_absent(
                callback_entry(context, token.expose(), &key, expires_at),
                now,
            )
            .await?;
    if !fresh {
        return Err(Reason::Internal.into());
    }
    Ok(StartedAuthentication {
        response: BackchannelAuthentication {
            auth_req_id: auth_req_id.expose().to_owned(),
            expires_in: expires_in.num_seconds(),
            interval: policy.interval.as_secs(),
        },
        channel: ChannelRequest {
            callback_uri: callback_uri.to_owned(),
            token,
            login_hint: user.username,
            client_id: client.client_id.clone(),
            scope: scopes.scope_claim(),
            consent: if client.consent_required {
                Consent::Required
            } else {
                Consent::NotRequired
            },
            binding_message: request.binding_message,
            acr_values: request.acr_values,
            expires_in: lifespan,
        },
    })
}

/// The enabled user, not a service account and without required actions pending, called
/// `hint`, or with that e-mail when the realm allows logging in with it.
async fn hinted_user(
    tx: &dyn TenantTransaction,
    realm: &Realm,
    hint: &str,
) -> OAuthResult<Option<User>> {
    let context = realm.context();
    let by_name = match Username::parse(hint) {
        Ok(username) => tx.users().get_by_username(context, &username).await?,
        Err(_) => None,
    };
    let found = match (by_name, Email::parse(hint)) {
        (Some(user), _) => Some(user),
        (None, Ok(email)) if realm.login.email.allows_login_with_email() => {
            tx.users().get_by_email(context, &email).await?
        }
        (None, _) => None,
    };
    Ok(found.filter(|user| user.enabled && !user.is_service_account() && set_up(user)))
}
