use chrono::DateTime;
use kc_model::{ClientSession, RefreshTokenState, User, UserSession};

use super::GrantContext;
use super::pipeline::active_user;
use super::rotation::{policy_for, present_refresh_token};
use crate::error::{OAuthResult, Reason};
use crate::token::RefreshToken;

/// What a refresh token of the request's client stands for while its session lives.
#[derive(Debug, Clone)]
pub(crate) struct Refreshable {
    pub(crate) session: UserSession,
    pub(crate) user: User,
    pub(crate) client_session: ClientSession,
    /// The client session's refresh tokens once the token was presented; none when it is no
    /// longer one its family accepts.
    pub(crate) rotation: Option<RefreshTokenState>,
}

impl RefreshToken {
    /// Whether the token was issued by the request's issuer to its client and has not expired.
    pub(crate) fn issued_to(&self, ctx: &GrantContext<'_>) -> bool {
        self.iss == ctx.issuer.url
            && self.client_id == ctx.client.client_id
            && self.exp > ctx.issuer.now.timestamp()
    }
}

/// The live session of `token`, a refresh token [`RefreshToken::issued_to`] the request's
/// client: refused when the session ended or is another user's, when the user is disabled or
/// gone, and when tokens issued when it was are revoked. Reads only.
pub(crate) async fn refreshable(
    ctx: &GrantContext<'_>,
    token: &RefreshToken,
) -> OAuthResult<Refreshable> {
    let now = ctx.issuer.now;
    let realm = ctx.realm.context();
    let issued_at = DateTime::from_timestamp(token.iat, 0).ok_or(Reason::InvalidRefreshToken)?;
    let session = ctx
        .tx
        .user_sessions()
        .get(realm, token.sid, now)
        .await?
        .filter(|session| session.user_id == token.sub)
        .ok_or(Reason::SessionExpired)?;
    let user = active_user(ctx, session.user_id, Some(issued_at)).await?;
    let client_session = ctx
        .tx
        .client_sessions()
        .get(realm, session.id, ctx.client.id, now)
        .await?
        .ok_or(Reason::SessionExpired)?;
    let policy = policy_for(
        ctx.realm.tokens.refresh_tokens,
        ctx.client.is_public(),
        token.cnf.is_some(),
    );
    let rotation = present_refresh_token(
        &client_session.refresh_tokens,
        &token.fam,
        &token.jti,
        policy,
    );
    Ok(Refreshable {
        session,
        user,
        client_session,
        rotation,
    })
}
