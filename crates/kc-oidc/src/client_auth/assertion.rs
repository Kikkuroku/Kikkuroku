use std::collections::BTreeSet;

use async_trait::async_trait;
use kc_crypto::{Jwk, JwkSet, UnverifiedJws};
use kc_model::{Client, JwksSource, SingleUseEntry};
use serde::Deserialize;

use super::lifetime::Stated;
use super::{AuthContext, ClientCredentials, CredentialCheck, JwksResolver};
use crate::error::{OAuthResult, Reason};
use crate::single_use::{self, UsedUp};
use crate::vocabulary::single_use::CLIENT_ASSERTION;

#[derive(Deserialize)]
struct AssertionClaims {
    iss: String,
    sub: String,
    #[serde(deserialize_with = "audiences")]
    aud: BTreeSet<String>,
    exp: i64,
    #[serde(default)]
    iat: Option<i64>,
    #[serde(default)]
    nbf: Option<i64>,
    jti: String,
}

fn audiences<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<BTreeSet<String>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Audience {
        One(String),
        Many(BTreeSet<String>),
    }
    Audience::deserialize(deserializer).map(|audience| match audience {
        Audience::One(single) => BTreeSet::from([single]),
        Audience::Many(all) => all,
    })
}

/// The key named by `kid`, or the only key when the assertion names none.
fn select(keys: &JwkSet, kid: Option<&str>) -> Option<Jwk> {
    keys.signing_key(kid).cloned()
}

/// The client's key set from `source`, fetched again when remote and `wanted` finds nothing
/// in it: whether `wanted` finds what it looks for.
pub(crate) async fn client_keys(
    source: &JwksSource,
    jwks: &dyn JwksResolver,
    wanted: impl Fn(&JwkSet) -> bool + Send,
) -> OAuthResult<bool> {
    match source {
        JwksSource::Inline(document) => serde_json::from_str::<JwkSet>(document)
            .map_err(|_| Reason::InvalidClientKeys.into())
            .map(|keys| wanted(&keys)),
        JwksSource::Url(url) => {
            if wanted(&jwks.resolve(url).await?) {
                Ok(true)
            } else {
                Ok(wanted(&jwks.refresh(url).await?))
            }
        }
    }
}

/// The client's key named by `kid` (the only one when `kid` is absent), from the keys of
/// `source`; a remote set is fetched again when it lacks the key.
pub(crate) async fn client_key(
    source: &JwksSource,
    kid: Option<&str>,
    jwks: &dyn JwksResolver,
) -> OAuthResult<Jwk> {
    picked_client_key(source, jwks, |keys| select(keys, kid)).await
}

/// The key `pick` takes from the client's keys of `source`; a remote set is fetched again when
/// `pick` takes none.
pub(crate) async fn picked_client_key(
    source: &JwksSource,
    jwks: &dyn JwksResolver,
    pick: impl Fn(&JwkSet) -> Option<Jwk> + Send,
) -> OAuthResult<Jwk> {
    match source {
        JwksSource::Inline(document) => serde_json::from_str::<JwkSet>(document)
            .map_err(|_| Reason::InvalidClientKeys)
            .map(|keys| pick(&keys))?,
        JwksSource::Url(url) => match pick(&jwks.resolve(url).await?) {
            Some(key) => Some(key),
            None => pick(&jwks.refresh(url).await?),
        },
    }
    .ok_or_else(|| Reason::NoMatchingClientKey.into())
}

/// `private_key_jwt`: an assertion signed with one of the client's keys, for this server,
/// within its lifetime and never seen before.
#[async_trait]
impl CredentialCheck for JwksSource {
    async fn check(
        &self,
        client: &Client,
        presented: &ClientCredentials,
        ctx: &AuthContext<'_>,
    ) -> OAuthResult<UsedUp> {
        let ClientCredentials::Assertion { assertion, .. } = presented else {
            return Err(Reason::AssertionRequired.into());
        };
        let jws = UnverifiedJws::parse(assertion).map_err(|_| Reason::MalformedAssertion)?;
        let key = client_key(self, jws.header().kid.as_deref(), ctx.jwks).await?;
        let payload = jws
            .verify(&key)
            .map_err(|_| Reason::InvalidAssertionSignature)?;
        let claims: AssertionClaims =
            serde_json::from_slice(&payload).map_err(|_| Reason::MalformedAssertion)?;
        let client_id = client.client_id.as_str();
        if claims.iss != client_id || claims.sub != client_id {
            return Err(Reason::AssertionSubjectMismatch.into());
        }
        if !ctx
            .audiences
            .iter()
            .any(|audience| claims.aud.contains(*audience))
        {
            return Err(Reason::AssertionAudienceMismatch.into());
        }
        let usable_until = Stated {
            exp: claims.exp,
            iat: claims.iat,
            nbf: claims.nbf,
        }
        .usable_until(ctx.now)?;
        let entry = SingleUseEntry::new(
            ctx.realm,
            single_use::key(CLIENT_ASSERTION, &[&client.id.to_string(), &claims.jti]),
            usable_until,
        );
        if ctx
            .tx
            .single_use()
            .put_if_absent(entry.clone(), ctx.now)
            .await?
        {
            Ok(UsedUp::of(entry))
        } else {
            Err(Reason::AssertionReplayed.into())
        }
    }
}
