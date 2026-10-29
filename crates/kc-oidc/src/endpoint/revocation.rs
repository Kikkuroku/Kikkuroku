use chrono::DateTime;
use kc_model::RevokedToken;

use super::bearer::unless_invalid;
use crate::client_policy::enforce;
use crate::error::{OAuthResult, Reason};
use crate::grant::GrantContext;
use crate::token::{AccessToken, RefreshToken, verify};

/// Revokes a token issued to the request's client (RFC 7009), when the realm's client policies
/// let it: a refresh token ends the client's session, an access token is rejected until it
/// expires. Unknown and invalid tokens are ignored.
pub async fn revoke(ctx: &GrantContext<'_>, token: &str) -> OAuthResult<()> {
    let realm = ctx.realm.context();
    let caller = ctx.client;
    let ours = |iss: &str| iss == ctx.issuer.url;
    if let Some(refresh) = unless_invalid(verify::<RefreshToken>(token, ctx.issuer.keys))? {
        if !ours(&refresh.iss) {
            return Ok(());
        }
        if refresh.client_id != caller.client_id {
            return Err(Reason::TokenNotIssuedToClient.into());
        }
        enforce(ctx.tx, ctx.realm, ctx.revocation(refresh.cnf.as_ref())).await?;
        ctx.tx
            .client_sessions()
            .delete(realm, refresh.sid, caller.id)
            .await?;
        return Ok(());
    }
    let Some(access) = unless_invalid(verify::<AccessToken>(token, ctx.issuer.keys))? else {
        return Ok(());
    };
    let expires_at = DateTime::from_timestamp(access.exp, 0).filter(|exp| *exp > ctx.issuer.now);
    match expires_at {
        Some(expires_at) if ours(&access.iss) => {
            if access.client_id != caller.client_id {
                return Err(Reason::TokenNotIssuedToClient.into());
            }
            enforce(ctx.tx, ctx.realm, ctx.revocation(access.cnf.as_ref())).await?;
            Ok(ctx
                .tx
                .revoked_tokens()
                .revoke(RevokedToken::new(realm, access.jti, expires_at))
                .await?)
        }
        _ => Ok(()),
    }
}
