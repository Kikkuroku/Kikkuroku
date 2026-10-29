//! Client-initiated backchannel authentication (OpenID Connect CIBA Core 1.0), poll and ping
//! modes: the client asks for a user's approval, the user's authentication device reports the
//! decision, and the client polls the token endpoint for the outcome, in the ping mode once
//! told that the request was decided.

mod channel;
mod decide;
mod ping;
mod record;
mod request;
mod start;

use async_trait::async_trait;
use kc_model::GrantType;

pub use self::channel::{
    AuthenticationChannel, ChannelDelivery, ChannelRequest, Consent, NoAuthenticationChannel,
};
pub use self::decide::{ChannelResponse, ChannelStatus, Decision, Verdict, decide_authentication};
pub use self::ping::{ClientNotifier, NoClientNotifier, NotificationToken, Ping};
use self::record::{AuthenticationStatus, PendingAuthentication, request_key};
pub use self::request::BindingMessage;
pub use self::start::{BackchannelAuthentication, StartedAuthentication, start_authentication};
use super::pipeline::{approved_tokens, pending_answer};
use super::{Grant, GrantContext};
use crate::error::{OAuthResult, Reason};
use crate::issue::TokenResponse;
use crate::params::Params;
use crate::restriction::AudienceRestriction;
use crate::vocabulary::param;

/// Polling with an `auth_req_id` (CIBA section 10.1): pending until the authentication device
/// reports the user's decision, then tokens of the session the approval started, once.
#[derive(Debug, Clone, Copy, Default)]
pub struct CibaGrant;

#[async_trait]
impl Grant for CibaGrant {
    fn grant_type(&self) -> GrantType {
        GrantType::Ciba
    }

    async fn exchange(
        &self,
        ctx: &GrantContext<'_>,
        params: &Params,
    ) -> OAuthResult<TokenResponse> {
        let now = ctx.issuer.now;
        let context = ctx.realm.context();
        let key = request_key(params.require(param::AUTH_REQ_ID)?);
        let entry = ctx
            .tx
            .single_use()
            .take(context, &key, now)
            .await?
            .ok_or(Reason::ExpiredAuthenticationRequest)?;
        let record =
            PendingAuthentication::of(&entry).ok_or(Reason::ExpiredAuthenticationRequest)?;
        if record.client_id != ctx.client.id {
            return Err(Reason::AuthenticationRequestClientMismatch.into());
        }
        match record.status {
            AuthenticationStatus::Pending => {
                let answer = pending_answer(record.polled_at, ctx.realm.oauth.ciba.interval, now)?;
                let polled = PendingAuthentication {
                    polled_at: Some(now),
                    ..record
                };
                ctx.tx
                    .single_use()
                    .put_if_absent(polled.entry(context, key, entry.expires_at)?, now)
                    .await?;
                Err(answer.into())
            }
            AuthenticationStatus::Denied => Err(Reason::AccessDenied.into()),
            AuthenticationStatus::Approved { user_session_id } => {
                approved_tokens(
                    ctx,
                    params,
                    user_session_id,
                    Some(&record.scope),
                    AudienceRestriction::default(),
                )
                .await
            }
        }
    }
}
