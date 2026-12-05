//! DPoP (RFC 9449): proofs that a client holds a key, and the binding of tokens to that key.

use chrono::{DateTime, TimeDelta};
use kc_crypto::{UnverifiedJws, fingerprint};
use kc_model::{RealmContext, SaturatingTime, SingleUseEntry, Timestamp};
use kc_storage::TenantTransaction;
use serde::{Deserialize, Serialize};
use url::{Position, Url};

use crate::error::{OAuthError, OAuthResult, Reason};
use crate::single_use::{self, UsedUp};
use crate::vocabulary::dpop::{
    CLAIMS, MALFORMED, METHOD, NO_KEY, PROOF_TYPE, REPLAYED, SIGNATURE, STALE, SYMMETRIC,
    TOKEN_HASH, URL, WRONG_TYPE,
};
use crate::vocabulary::single_use::DPOP_PROOF;

/// How long after its `iat` a proof is accepted.
const PROOF_LIFETIME: TimeDelta = TimeDelta::seconds(10);
/// How far the client's clock may differ from this server's.
const CLOCK_SKEW: TimeDelta = TimeDelta::seconds(15);

/// The key a DPoP proof shows the client holds: its JWK SHA-256 thumbprint (RFC 9449
/// section 6.1).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct DpopKey {
    pub jkt: String,
}

/// The request a proof came with: its method and URL.
#[derive(Debug, Clone, Copy)]
pub struct ProofTarget<'a> {
    pub method: &'a str,
    pub url: &'a str,
}

#[derive(Deserialize)]
struct ProofClaims {
    jti: String,
    htm: String,
    htu: String,
    iat: i64,
    #[serde(default)]
    ath: Option<String>,
}

/// A proof whose signature and claims check out, before its `jti` is used up.
struct Checked {
    confirmation: DpopKey,
    jti: String,
    htu: String,
    issued_at: Timestamp,
}

/// Verifies the DPoP proof `raw` sent with a request to `target` (and `access_token`, when the
/// request presents one) and uses it up: the key the client proved it holds.
pub async fn verify_proof(
    tx: &dyn TenantTransaction,
    realm: RealmContext,
    raw: &str,
    target: ProofTarget<'_>,
    access_token: Option<&str>,
    now: Timestamp,
) -> OAuthResult<DpopKey> {
    proven(tx, realm, raw, target, access_token, now)
        .await
        .map(|(key, _)| key)
}

/// [`verify_proof`], with what the proof used up: the caller keeps it used up when it rolls
/// the request's transaction back.
pub async fn proven(
    tx: &dyn TenantTransaction,
    realm: RealmContext,
    raw: &str,
    target: ProofTarget<'_>,
    access_token: Option<&str>,
    now: Timestamp,
) -> OAuthResult<(DpopKey, UsedUp)> {
    let proof = checked(raw, target, access_token, now)?;
    let key = fingerprint([proof.htu.as_str(), proof.jti.as_str()].concat().as_bytes());
    let entry = SingleUseEntry::new(
        realm,
        single_use::key(DPOP_PROOF, &[&key]),
        proof
            .issued_at
            .saturating_add(PROOF_LIFETIME)
            .saturating_add(CLOCK_SKEW),
    );
    if tx.single_use().put_if_absent(entry.clone(), now).await? {
        Ok((proof.confirmation, UsedUp::of(entry)))
    } else {
        Err(refused(REPLAYED))
    }
}

fn checked(
    raw: &str,
    target: ProofTarget<'_>,
    access_token: Option<&str>,
    now: Timestamp,
) -> OAuthResult<Checked> {
    let jws = UnverifiedJws::parse(raw.trim()).map_err(|_| refused(MALFORMED))?;
    let header = jws.header().clone();
    if header.typ.as_deref() != Some(PROOF_TYPE) {
        return Err(refused(WRONG_TYPE));
    }
    if header.alg.is_symmetric() {
        return Err(refused(SYMMETRIC));
    }
    let jwk = header.jwk.ok_or_else(|| refused(NO_KEY))?;
    let payload = jws.verify(&jwk).map_err(|_| refused(SIGNATURE))?;
    let claims: ProofClaims = serde_json::from_slice(&payload).map_err(|_| refused(CLAIMS))?;
    if claims.htm != target.method {
        return Err(refused(METHOD));
    }
    if !same_resource(&claims.htu, target.url) {
        return Err(refused(URL));
    }
    let issued_at = DateTime::from_timestamp(claims.iat, 0)
        .filter(|issued_at| {
            *issued_at <= now.saturating_add(CLOCK_SKEW)
                && *issued_at
                    >= now
                        .saturating_sub(PROOF_LIFETIME)
                        .saturating_sub(CLOCK_SKEW)
        })
        .ok_or_else(|| refused(STALE))?;
    let token_hash = access_token.map(|token| fingerprint(token.as_bytes()));
    if token_hash.is_some() && claims.ath != token_hash {
        return Err(refused(TOKEN_HASH));
    }
    Ok(Checked {
        confirmation: DpopKey {
            jkt: jwk.thumbprint(),
        },
        jti: claims.jti,
        htu: claims.htu,
        issued_at,
    })
}

/// Whether `htu` names `url`, ignoring query and fragment (RFC 9449 section 4.3).
fn same_resource(htu: &str, url: &str) -> bool {
    let resource = |raw: &str| {
        Url::parse(raw)
            .ok()
            .map(|url| url[..Position::AfterPath].to_owned())
    };
    resource(htu).is_some_and(|htu| Some(htu) == resource(url))
}

fn refused(reason: &'static str) -> OAuthError {
    Reason::InvalidDpopProof(reason).into()
}
