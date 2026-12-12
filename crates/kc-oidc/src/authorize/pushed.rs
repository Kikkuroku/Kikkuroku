use chrono::TimeDelta;
use kc_crypto::{hash_secret, random_token};
use kc_model::{Client, Realm, SaturatingTime, SingleUseEntry};
use kc_storage::TenantTransaction;
use serde::Serialize;

use super::form::{RequestForm, Unpacked};
use super::object::RequestObjectContext;
use super::once::unpacked_once;
use super::request::{AuthorizeError, validate};
use crate::client_policy::{PolicyEvent, enforce};
use crate::dpop::DpopKey;
use crate::error::{OAuthError, OAuthResult, Reason};
use crate::params::Params;
use crate::single_use;
use crate::vocabulary::{
    PUSHED_REQUEST_BYTES, PUSHED_REQUEST_URI_PREFIX, dpop, param, single_use as namespace,
};

/// The response to a pushed authorization request (RFC 9126 section 2.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PushedRequest {
    pub request_uri: String,
    pub expires_in: i64,
}

/// Validates the authorization request an authenticated `client` pushes, as parameters or as a
/// request object, and keeps it for one use until the realm's `request_uri` lifespan passes.
/// A DPoP proof sent along binds the code to its key (`dpop_jkt`, RFC 9449 section 10.1).
pub async fn push(
    tx: &dyn TenantTransaction,
    realm: &Realm,
    client: &Client,
    params: &Params,
    dpop: Option<&DpopKey>,
    objects: &RequestObjectContext<'_>,
) -> OAuthResult<PushedRequest> {
    if params.get(param::REQUEST_URI).is_some() {
        return Err(Reason::RequestUriInPushedRequest.into());
    }
    let now = objects.now;
    let Unpacked { params, form } =
        &unpacked_once(tx, realm.context(), objects, client, params).await?;
    let requested_jkt = params.get(param::DPOP_JKT);
    if let (Some(requested), Some(proven)) = (requested_jkt, dpop)
        && requested != proven.jkt
    {
        return Err(Reason::InvalidDpopProof(dpop::KEY_MISMATCH).into());
    }
    let context = realm.context();
    let realm_scopes = tx.client_scopes().list(context).await?;
    let proven_jkt = dpop.filter(|_| requested_jkt.is_none());
    let params = params
        .clone()
        .with(param::CLIENT_ID, client.client_id.as_str());
    let params = match proven_jkt {
        Some(proven) => params.with(param::DPOP_JKT, proven.jkt.as_str()),
        None => params,
    };
    let request = validate(Some(client), realm_scopes, &params).map_err(|err| match err {
        AuthorizeError::Show(error) | AuthorizeError::Redirect { error, .. } => error,
    })?;
    let event = PolicyEvent::PushedRequest {
        client,
        request: &request,
        form: *form,
    };
    enforce(tx, realm, event).await?;
    let lifespan = TimeDelta::from_std(realm.oauth.par.request_uri_lifespan)
        .map_err(|_| OAuthError::from(Reason::Internal))?;
    let request_uri = [
        PUSHED_REQUEST_URI_PREFIX,
        random_token(PUSHED_REQUEST_BYTES)?.expose(),
    ]
    .concat();
    let record = serde_json::to_string(&params).map_err(|_| Reason::Internal)?;
    let entry = SingleUseEntry::new(
        context,
        entry_key(&request_uri),
        now.saturating_add(lifespan),
    )
    .with(namespace::RECORD, record)
    .with(namespace::REQUEST_FORM, form.as_str());
    if tx.single_use().put_if_absent(entry, now).await? {
        Ok(PushedRequest {
            request_uri,
            expires_in: lifespan.num_seconds(),
        })
    } else {
        Err(Reason::Internal.into())
    }
}

/// The parameters of the authorization request: the pushed ones a `request_uri` names, those
/// of a request object, or `params` themselves, with the form they came in (a pushed request
/// keeps the form it was pushed in). Clients that require pushed requests must use one.
pub async fn resolve(
    tx: &dyn TenantTransaction,
    realm: &Realm,
    client: Option<&Client>,
    params: &Params,
    objects: &RequestObjectContext<'_>,
) -> Result<Unpacked, AuthorizeError> {
    let show = |reason: Reason| AuthorizeError::Show(reason.into());
    let now = objects.now;
    let Some(request_uri) = params.get(param::REQUEST_URI) else {
        let required = client
            .and_then(Client::oidc)
            .is_some_and(|settings| settings.require_par);
        if required {
            return Err(show(Reason::PushedRequestRequired));
        }
        return match client {
            Some(client) => unpacked_once(tx, realm.context(), objects, client, params)
                .await
                .map_err(AuthorizeError::Show),
            None => Ok(Unpacked::plain(params.clone())),
        };
    };
    let client = client.ok_or_else(|| show(Reason::UnknownClient))?;
    let entry = tx
        .single_use()
        .take(realm.context(), &entry_key(request_uri), now)
        .await
        .map_err(|err| AuthorizeError::Show(err.into()))?
        .ok_or_else(|| show(Reason::InvalidRequestUri))?;
    let form = RequestForm::of_record(entry.value.get(namespace::REQUEST_FORM).map(String::as_str));
    entry
        .value
        .get(namespace::RECORD)
        .and_then(|record| serde_json::from_str::<Params>(record).ok())
        .filter(|pushed| pushed.get(param::CLIENT_ID) == Some(client.client_id.as_str()))
        .map(|params| Unpacked { params, form })
        .ok_or_else(|| show(Reason::InvalidRequestUri))
}

fn entry_key(request_uri: &str) -> String {
    single_use::key(
        namespace::PUSHED_REQUEST,
        &[hash_secret(request_uri).as_phc()],
    )
}
