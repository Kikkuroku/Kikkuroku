use super::session::{LoggedOut, end};
use crate::client_policy::enforce;
use crate::endpoint::EndpointContext;
use crate::error::{OAuthError, OAuthResult, Reason};
use crate::grant::GrantContext;
use crate::token::{RefreshToken, verify};

/// Ends the user session of `refresh_token` and its client sessions at the request of the
/// client it was issued to, when the realm's client policies let it. Expired refresh tokens
/// are accepted; one whose client no longer takes part in a live session ends nothing. The
/// clients are to be told after the transaction committed.
pub async fn log_out_with_refresh_token(
    ctx: &GrantContext<'_>,
    refresh_token: &str,
) -> OAuthResult<LoggedOut> {
    let invalid = || OAuthError::from(Reason::InvalidRefreshToken);
    let token: RefreshToken = verify(refresh_token, ctx.issuer.keys).map_err(|_| invalid())?;
    if token.iss != ctx.issuer.url || token.client_id != ctx.client.client_id {
        return Err(invalid());
    }
    if let Some(bound) = &token.cnf {
        ctx.holds(bound)?;
    }
    enforce(ctx.tx, ctx.realm, ctx.revocation(token.cnf.as_ref())).await?;
    let realm = ctx.realm.context();
    let now = ctx.issuer.now;
    let Some(session) = ctx.tx.user_sessions().get(realm, token.sid, now).await? else {
        return Ok(LoggedOut::default());
    };
    if session.user_id != token.sub || token.iat < session.started_at.unix_seconds() {
        return Err(invalid());
    }
    let taking_part = ctx
        .tx
        .client_sessions()
        .get(realm, session.id, ctx.client.id, now)
        .await?
        .is_some();
    if !taking_part {
        return Ok(LoggedOut::default());
    }
    let endpoint = EndpointContext {
        tx: ctx.tx,
        realm: ctx.realm,
        issuer: ctx.issuer,
        registry: ctx.registry,
    };
    end(&endpoint, session).await
}
