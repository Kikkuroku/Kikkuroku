use chrono::DateTime;
use kc_model::{Client, ClientId, ClientSession, User, UserSession, UserSessionId};

use super::EndpointContext;
use kc_crypto::x509::CertificateThumbprint;

use crate::dpop::{ProofTarget, verify_proof};
use crate::error::{OAuthError, OAuthErrorKind, OAuthResult, Reason};
use crate::organization::OrganizationSelection;
use crate::token::{AccessToken, verify};

/// A verified, unexpired, unrevoked access token and what it refers to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveToken {
    pub claims: AccessToken,
    pub client: Client,
    /// The session's user, or the client's service account for tokens without a session.
    pub user: User,
    pub session: Option<(UserSession, ClientSession)>,
}

impl ActiveToken {
    /// The organizations the login behind the token chose; every one for a token without a
    /// session.
    pub fn organizations(&self) -> OrganizationSelection {
        self.session.as_ref().map_or(
            OrganizationSelection::Unrestricted,
            |(_, client_session)| OrganizationSelection::of(&client_session.notes),
        )
    }
}

/// How a request presents its access token (RFC 6750, RFC 9449 section 7).
#[derive(Debug, Clone, Copy)]
pub enum Presented<'a> {
    Bearer(&'a str),
    /// With the DPoP proof sent along, for the request it came with.
    Dpop {
        token: &'a str,
        proof: &'a str,
        target: ProofTarget<'a>,
    },
}

/// The active access token `presented`, on a request with the TLS client certificate
/// `certificate`, presented as its binding requires: a token bound to a DPoP key with a proof
/// of that key, a token bound to a certificate on a request with that certificate. Every
/// failure besides storage errors is `invalid_token`.
pub async fn presented_access_token(
    ctx: &EndpointContext<'_>,
    presented: Presented<'_>,
    certificate: Option<&CertificateThumbprint>,
) -> OAuthResult<ActiveToken> {
    let (token, proven) = match presented {
        Presented::Bearer(token) => (token, None),
        Presented::Dpop {
            token,
            proof,
            target,
        } => {
            let realm = ctx.realm.context();
            let proven = verify_proof(ctx.tx, realm, proof, target, Some(token), ctx.issuer.now)
                .await
                .map_err(|err| match err.kind() {
                    OAuthErrorKind::InvalidDpopProof => OAuthError::from(Reason::InvalidToken),
                    _ => err,
                })?;
            (token, Some(proven))
        }
    };
    let active = active(ctx, token).await?;
    let held = active
        .claims
        .cnf
        .as_ref()
        .map_or(proven.is_none(), |bound| {
            proven.is_some() == bound.jkt.is_some() && bound.held_by(proven.as_ref(), certificate)
        });
    if held {
        Ok(active)
    } else {
        Err(Reason::InvalidToken.into())
    }
}

/// The active access token `token` presented as a bearer token; tokens bound to a DPoP key
/// are refused. Every failure besides storage errors is `invalid_token`, without telling why.
pub async fn active_access_token(
    ctx: &EndpointContext<'_>,
    token: &str,
) -> OAuthResult<ActiveToken> {
    let active = active(ctx, token).await?;
    if active.claims.cnf.is_some() {
        Err(Reason::InvalidToken.into())
    } else {
        Ok(active)
    }
}

/// The active access token `token`, however it is bound.
pub(crate) async fn active(ctx: &EndpointContext<'_>, token: &str) -> OAuthResult<ActiveToken> {
    let invalid = || OAuthError::from(Reason::InvalidToken);
    let now = ctx.issuer.now;
    let realm = ctx.realm.context();
    let claims: AccessToken = verify(token, ctx.issuer.keys)?;
    let issued_at = DateTime::from_timestamp(claims.iat, 0).ok_or_else(invalid)?;
    if claims.iss != ctx.issuer.url || claims.exp <= now.timestamp() {
        return Err(invalid());
    }
    let client = ctx
        .tx
        .clients()
        .get_by_client_id(realm, &claims.client_id)
        .await?
        .filter(|client| client.enabled)
        .ok_or_else(invalid)?;
    if ctx
        .tx
        .revoked_tokens()
        .is_revoked(realm, &claims.jti, now)
        .await?
    {
        return Err(invalid());
    }
    let session = match claims.sid {
        Some(sid) => Some(sessions(ctx, sid, client.id).await?.ok_or_else(invalid)?),
        None => None,
    };
    let user = match &session {
        Some((session, _)) => ctx.tx.users().get(realm, session.user_id).await?,
        None => ctx.tx.users().get_service_account(realm, client.id).await?,
    }
    .filter(|user| user.enabled)
    .ok_or_else(invalid)?;
    let revoked = [
        ctx.realm.tokens.revoked_before,
        client.revoked_before,
        user.revoked_before,
    ]
    .into_iter()
    .flatten()
    .any(|revoked_before| issued_at < revoked_before);
    if revoked {
        return Err(invalid());
    }
    Ok(ActiveToken {
        claims,
        client,
        user,
        session,
    })
}

async fn sessions(
    ctx: &EndpointContext<'_>,
    sid: UserSessionId,
    client: ClientId,
) -> OAuthResult<Option<(UserSession, ClientSession)>> {
    let now = ctx.issuer.now;
    let realm = ctx.realm.context();
    let Some(session) = ctx.tx.user_sessions().get(realm, sid, now).await? else {
        return Ok(None);
    };
    if let Some(impersonation) = session.impersonated_by {
        let actor_still_acting = ctx
            .tx
            .user_sessions()
            .get(realm, impersonation.actor_session, now)
            .await?
            .is_some_and(|actor| actor.impersonating == Some(session.id));
        if !actor_still_acting {
            return Ok(None);
        }
    }
    Ok(ctx
        .tx
        .client_sessions()
        .get(realm, sid, client, now)
        .await?
        .map(|client_session| (session, client_session)))
}

/// `Ok(None)` for invalid tokens, other errors unchanged.
pub(super) fn unless_invalid<T>(result: OAuthResult<T>) -> OAuthResult<Option<T>> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(err) if err.kind() == OAuthErrorKind::InvalidToken => Ok(None),
        Err(err) => Err(err),
    }
}
