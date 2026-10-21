use chrono::DateTime;
use kc_model::{Client, RevokedToken};

use super::EndpointContext;
use super::bearer::unless_invalid;
use crate::error::{OAuthResult, Reason};
use crate::token::{AccessToken, RefreshToken, verify};

/// Revokes a token issued to `caller` (RFC 7009): a refresh token ends the client's session,
/// an access token is rejected until it expires. Unknown and invalid tokens are ignored.
pub async fn revoke(ctx: &EndpointContext<'_>, caller: &Client, token: &str) -> OAuthResult<()> {
    let realm = ctx.realm.context();
    let ours = |iss: &str| iss == ctx.issuer.url;
    if let Some(refresh) = unless_invalid(verify::<RefreshToken>(token, ctx.issuer.keys))? {
        if !ours(&refresh.iss) {
            return Ok(());
        }
        if refresh.client_id != caller.client_id {
            return Err(Reason::TokenNotIssuedToClient.into());
        }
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
            Ok(ctx
                .tx
                .revoked_tokens()
                .revoke(RevokedToken::new(realm, access.jti, expires_at))
                .await?)
        }
        _ => Ok(()),
    }
}
