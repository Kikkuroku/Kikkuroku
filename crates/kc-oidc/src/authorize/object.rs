use std::collections::BTreeSet;
use std::fmt;

use chrono::{DateTime, TimeDelta};
use kc_crypto::{DecryptionKey, EncryptedJwe, UnverifiedJws, is_jwe};
use kc_model::{
    Client, ClientAuthentication, KeyAlgorithm, RequestObjectRequirement, RequestObjects, Timestamp,
};
use serde::Deserialize;
use serde_json::{Map, Value};

use super::form::{RequestForm, Unpacked};
use super::once::Once;
use crate::client_auth::{JwksResolver, client_key};
use crate::error::{OAuthError, OAuthResult, Reason};
use crate::params::Params;
use crate::vocabulary::param;
use crate::vocabulary::request_object::{
    ALGORITHM, AUDIENCE, CLAIMS, ENCRYPTION, EXPIRED, ISSUER, LIFETIME, MALFORMED, NESTED,
    NO_CLIENT_KEYS, NOT_YET_VALID, SIGNATURE, UNDECRYPTABLE,
};

/// The longest a request object may be valid for (FAPI 2.0 Message Signing).
const MAX_LIFETIME: TimeDelta = TimeDelta::hours(1);

/// What verifying request objects needs: the issuer they are addressed to, the clients' remote
/// key sets, the realm's keys encrypted ones are decrypted with, and the time.
#[derive(Clone, Copy)]
pub struct RequestObjectContext<'a> {
    pub issuer: &'a str,
    pub jwks: &'a dyn JwksResolver,
    pub decryption: &'a [DecryptionKey],
    pub now: Timestamp,
}

impl fmt::Debug for RequestObjectContext<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RequestObjectContext")
            .field("issuer", &self.issuer)
            .field("now", &self.now)
            .finish_non_exhaustive()
    }
}

#[derive(Deserialize)]
struct ObjectClaims {
    iss: String,
    #[serde(deserialize_with = "crate::token::audience::deserialize")]
    aud: BTreeSet<String>,
    client_id: String,
    exp: i64,
    #[serde(default)]
    nbf: Option<i64>,
    #[serde(default)]
    jti: Option<String>,
}

/// The authorization request in `params`: the parameters of its signed request object
/// (`request`, RFC 9101), encrypted for the realm or not, and `client_id` when it has one,
/// otherwise `params` themselves. Only a request object's parameters count (RFC 9101 section
/// 6.3), and a repeatable one may be an array. Clients that require request objects must send
/// one. The answer says which of the two forms the request came in. The object is verified,
/// not used up: the authorization and pushed request endpoints take one that names a `jti`
/// only once.
pub async fn unpacked(
    ctx: &RequestObjectContext<'_>,
    client: &Client,
    params: &Params,
) -> OAuthResult<Unpacked> {
    opened(ctx, client, params)
        .await
        .map(|(unpacked, _)| unpacked)
}

/// [`unpacked`], with what makes the request object usable once, when it names a `jti`.
pub(super) async fn opened(
    ctx: &RequestObjectContext<'_>,
    client: &Client,
    params: &Params,
) -> OAuthResult<(Unpacked, Option<Once>)> {
    let settings = client.oidc().cloned().unwrap_or_default();
    let Some(object) = params.get(param::REQUEST) else {
        return match settings.request_objects.requirement {
            RequestObjectRequirement::Optional => Ok((Unpacked::plain(params.clone()), None)),
            RequestObjectRequirement::Required => Err(Reason::RequestObjectRequired.into()),
        };
    };
    let ClientAuthentication::PrivateKeyJwt(source) = &client.authentication else {
        return Err(refused(NO_CLIENT_KEYS));
    };
    let signed = signed_object(ctx, settings.request_objects, object)?;
    let jws = UnverifiedJws::parse(&signed).map_err(|_| refused(MALFORMED))?;
    let algorithm = jws.header().alg;
    let allowed = settings
        .request_objects
        .signing_algorithm
        .map_or(!algorithm.is_symmetric(), |required| {
            KeyAlgorithm::from(required) == algorithm
        });
    if !allowed {
        return Err(refused(ALGORITHM));
    }
    let key = client_key(source, jws.header().kid.as_deref(), ctx.jwks)
        .await
        .map_err(|err| match err.reason() {
            Reason::NoMatchingClientKey | Reason::InvalidClientKeys => refused(SIGNATURE),
            _ => err,
        })?;
    let payload = jws.verify(&key).map_err(|_| refused(SIGNATURE))?;
    let members: Map<String, Value> =
        serde_json::from_slice(&payload).map_err(|_| refused(CLAIMS))?;
    let claims: ObjectClaims =
        serde_json::from_value(Value::Object(members.clone())).map_err(|_| refused(CLAIMS))?;
    let expires_at = checked(ctx, client, &claims)?;
    if members.contains_key(param::REQUEST) || members.contains_key(param::REQUEST_URI) {
        return Err(refused(NESTED));
    }
    let unpacked = Unpacked {
        params: Params::parse(members.into_iter().flat_map(parameters))?,
        form: RequestForm::SignedObject,
    };
    let once = claims.jti.map(|jti| Once { jti, expires_at });
    Ok((unpacked, once))
}

/// The signed request object in `object`: `object` itself, or decrypted with the realm's keys
/// when encrypted for the realm with algorithms the client may use.
fn signed_object(
    ctx: &RequestObjectContext<'_>,
    settings: RequestObjects,
    object: &str,
) -> OAuthResult<String> {
    if !is_jwe(object) {
        return Ok(object.to_owned());
    }
    let jwe = EncryptedJwe::parse(object).map_err(|_| refused(MALFORMED))?;
    let header = jwe.header();
    let allowed = settings.encryption.is_none_or(|required| {
        required.key_management == header.alg && required.content == header.enc
    });
    if !allowed {
        return Err(refused(ENCRYPTION));
    }
    let signed = jwe
        .decrypt(ctx.decryption)
        .map_err(|_| refused(UNDECRYPTABLE))?;
    String::from_utf8(signed).map_err(|_| refused(MALFORMED))
}

/// The request parameters of one member: one per string of an array for a repeatable
/// parameter, else one.
fn parameters((name, value): (String, Value)) -> Vec<(String, String)> {
    match value {
        Value::Array(values) if Params::is_repeatable(&name) => values
            .into_iter()
            .map(|value| (name.clone(), parameter(value)))
            .collect(),
        other => vec![(name, parameter(other))],
    }
}

/// Addressed by the client to this server, and valid now for at most an hour: from its `nbf`,
/// or without one from now, so that no object outlives the hour. Answers when it expires.
fn checked(
    ctx: &RequestObjectContext<'_>,
    client: &Client,
    claims: &ObjectClaims,
) -> OAuthResult<Timestamp> {
    let client_id = client.client_id.as_str();
    if claims.iss != client_id || claims.client_id != client_id {
        return Err(refused(ISSUER));
    }
    if !claims.aud.contains(ctx.issuer) {
        return Err(refused(AUDIENCE));
    }
    let instant =
        |seconds: i64| DateTime::from_timestamp(seconds, 0).ok_or_else(|| refused(CLAIMS));
    let expires_at = instant(claims.exp)?;
    if expires_at <= ctx.now {
        return Err(refused(EXPIRED));
    }
    let not_before = claims.nbf.map(instant).transpose()?;
    if not_before.is_some_and(|not_before| not_before > ctx.now) {
        return Err(refused(NOT_YET_VALID));
    }
    let valid_from = not_before.unwrap_or(ctx.now);
    if expires_at.signed_duration_since(valid_from) > MAX_LIFETIME {
        return Err(refused(LIFETIME));
    }
    Ok(expires_at)
}

/// A member of a request object as a request parameter: strings as they are, other values as
/// JSON (e.g. `claims`, `max_age`).
fn parameter(value: Value) -> String {
    match value {
        Value::String(text) => text,
        other => other.to_string(),
    }
}

fn refused(reason: &'static str) -> OAuthError {
    Reason::InvalidRequestObject(reason).into()
}
