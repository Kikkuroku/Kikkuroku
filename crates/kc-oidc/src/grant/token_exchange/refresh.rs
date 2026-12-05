use kc_core::client_session_expiry;
use kc_model::vocabulary::scope;
use kc_model::{ClientSession, SessionKind};

use super::exchange::Exchange;
use crate::error::{OAuthResult, Reason};
use crate::grant::GrantContext;
use crate::grant::pipeline::{SessionTokens, mappers};
use crate::issue::TokenResponse;
use crate::organization::OrganizationSelection;

impl Exchange<'_> {
    /// Access and refresh tokens through the client's session in the subject token's online
    /// session, which takes the exchange's scopes and keeps to the organizations both it and
    /// the subject token's login chose.
    pub(super) async fn refreshable(&self, ctx: &GrantContext<'_>) -> OAuthResult<TokenResponse> {
        let session = self
            .session
            .filter(|session| session.kind == SessionKind::Online)
            .ok_or(Reason::RefreshNeedsOnlineSession)?;
        if self
            .granted
            .scopes()
            .iter()
            .any(|granted| granted.name == scope::OFFLINE_ACCESS)
        {
            return Err(Reason::OfflineAccessExchange.into());
        }
        let mappers = mappers(ctx.client, self.granted);
        self.subject(ctx, &mappers).await?;
        let now = ctx.issuer.now;
        let existing = ctx
            .tx
            .client_sessions()
            .get(ctx.realm.context(), session.id, ctx.client.id, now)
            .await?;
        let started_at = existing.as_ref().map_or(now, |current| current.started_at);
        let expires_at = client_session_expiry(&ctx.realm.sessions, session, started_at, now);
        let kept = existing.map_or_else(
            || ClientSession::new(session, ctx.client.id, now, expires_at),
            |current| current.refreshed(now, expires_at),
        );
        let organizations = OrganizationSelection::of(&kept.notes).within(self.organizations);
        let client_session = ClientSession {
            scopes: self.granted.ids(),
            notes: organizations.noted(kept.notes.clone()),
            ..kept
        };
        SessionTokens {
            user: self.user,
            session,
            client_session,
            scopes: self.granted,
            refresh_scope: self.granted.scope_claim(),
            acr: self.acr,
            nonce: None,
            restriction: self.restriction.clone(),
            refresh_restriction: self.restriction.clone(),
            family: None,
        }
        .issue(ctx)
        .await
    }
}
