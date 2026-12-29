use kc_model::{ClientSession, ProtocolMapper, TokenTarget, User, UserSession};

use crate::claims::TokenSubject;
use crate::error::{OAuthResult, Reason};
use crate::grant::GrantContext;
use crate::grant::pipeline::{load_subject, mappers};
use crate::issue::{Issuance, TokenResponse};
use crate::organization::OrganizationSelection;
use crate::restriction::AudienceRestriction;
use crate::scope::GrantedScopes;
use crate::token::Actor;
use crate::vocabulary::NOT_APPLICABLE;

/// What an exchange issues tokens for.
pub(super) struct Exchange<'a> {
    pub(super) user: &'a User,
    pub(super) session: Option<&'a UserSession>,
    pub(super) granted: &'a GrantedScopes,
    pub(super) acr: Option<&'a str>,
    pub(super) restriction: &'a AudienceRestriction,
    /// The delegate acting for `user`.
    pub(super) actor: Option<&'a Actor>,
    /// The organizations the login behind the subject token chose, which the tokens keep to.
    pub(super) organizations: &'a OrganizationSelection,
}

impl Exchange<'_> {
    /// The subject of the tokens; refused when the client's access token would not have every
    /// requested audience.
    pub(super) async fn subject(
        &self,
        ctx: &GrantContext<'_>,
        mappers: &[&ProtocolMapper],
    ) -> OAuthResult<TokenSubject> {
        let loaded = load_subject(
            ctx,
            self.user,
            self.session,
            self.granted,
            mappers,
            self.acr,
            self.organizations,
        )
        .await?;
        let requested = &self.restriction.clients;
        if !requested.is_empty() {
            let (_, available) = ctx
                .registry
                .map_claims(
                    ctx.tx,
                    mappers.iter().copied(),
                    TokenTarget::AccessToken,
                    &loaded,
                )
                .await?
                .into_parts();
            let missing: Vec<String> = requested.difference(&available).cloned().collect();
            if !missing.is_empty() {
                return Err(Reason::AudienceNotAvailable(missing).into());
            }
        }
        Ok(loaded)
    }

    /// The bounds of the session for tokens that are not refreshed.
    fn bounds(&self, ctx: &GrantContext<'_>) -> Option<ClientSession> {
        self.session.map(|session| {
            ClientSession::new(session, ctx.client.id, ctx.issuer.now, session.expires_at)
        })
    }

    pub(super) async fn access_token(&self, ctx: &GrantContext<'_>) -> OAuthResult<TokenResponse> {
        let mappers = mappers(ctx.client, self.granted);
        let subject = self.subject(ctx, &mappers).await?;
        let bounds = self.bounds(ctx);
        let confirmation = ctx.confirmation();
        let access = ctx
            .issuer
            .access_token(&Issuance {
                tx: ctx.tx,
                realm: ctx.realm,
                subject: &subject,
                scopes: self.granted,
                client_session: bounds.as_ref(),
                mappers: &mappers,
                registry: ctx.registry,
                requested_audience: self.restriction,
                confirmation: confirmation.as_ref(),
                actor: self.actor,
            })
            .await?;
        Ok(ctx.issuer.response(access, None, None))
    }

    /// An ID token in place of the access token, of no token type (RFC 8693 section 2.2.1).
    pub(super) async fn id_token(&self, ctx: &GrantContext<'_>) -> OAuthResult<TokenResponse> {
        let mappers = mappers(ctx.client, self.granted);
        let subject = self.subject(ctx, &mappers).await?;
        let bounds = self.bounds(ctx);
        let confirmation = ctx.confirmation();
        let id = ctx
            .issuer
            .id_token(
                &Issuance {
                    tx: ctx.tx,
                    realm: ctx.realm,
                    subject: &subject,
                    scopes: self.granted,
                    client_session: bounds.as_ref(),
                    mappers: &mappers,
                    registry: ctx.registry,
                    requested_audience: self.restriction,
                    confirmation: confirmation.as_ref(),
                    actor: self.actor,
                },
                None,
                None,
                None,
            )
            .await?;
        Ok(TokenResponse {
            expires_in: id
                .claims
                .exp
                .saturating_sub(ctx.issuer.now.unix_seconds())
                .max(0),
            access_token: id.token,
            token_type: NOT_APPLICABLE,
            refresh_token: None,
            refresh_expires_in: None,
            id_token: None,
            scope: self.granted.scope_claim(),
            issued_token_type: None,
        })
    }
}
