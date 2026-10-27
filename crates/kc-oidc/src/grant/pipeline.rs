use std::collections::BTreeSet;

use kc_core::effective_roles;
use kc_model::{
    Client, ClientScope, ClientSession, ConsentScreen, ProtocolMapper, RefreshTokenState,
    Timestamp, User, UserId, UserSession,
};

use super::GrantContext;
use crate::access::granted_roles;
use crate::claims::{RoleGrant, SubjectRequest, TokenSubject};
use crate::error::{OAuthResult, Reason};
use crate::issue::{Issuance, TokenResponse};
use crate::organization::OrganizationSelection;
use crate::scope::GrantedScopes;

/// Mappers of the granted scopes, then the client's own.
pub(crate) fn mappers<'a>(
    client: &'a Client,
    scopes: &'a GrantedScopes,
) -> Vec<&'a ProtocolMapper> {
    scopes
        .scopes()
        .iter()
        .flat_map(|scope| scope.protocol_mappers.values())
        .chain(client.protocol_mappers.values())
        .collect()
}

pub(crate) async fn realm_scopes(ctx: &GrantContext<'_>) -> OAuthResult<Vec<ClientScope>> {
    Ok(ctx.tx.client_scopes().list(ctx.realm.context()).await?)
}

/// The token subject for `user`: roles granted through the client and scopes, adjusted by
/// role mappers, and whatever the mappers read.
pub(crate) async fn load_subject(
    ctx: &GrantContext<'_>,
    user: &User,
    session: Option<&UserSession>,
    scopes: &GrantedScopes,
    mappers: &[&ProtocolMapper],
    acr: Option<&str>,
    organizations: &OrganizationSelection,
) -> OAuthResult<TokenSubject> {
    let realm = ctx.realm.context();
    let effective = effective_roles(ctx.tx, realm, user.id).await?;
    let granted = granted_roles(ctx.tx, realm, ctx.client, scopes, effective).await?;
    let grant = ctx
        .registry
        .map_roles(mappers.iter().copied(), RoleGrant::new(granted));
    let needs = ctx.registry.needs(mappers.iter().copied());
    Ok(TokenSubject::load(
        ctx.tx,
        realm,
        SubjectRequest {
            user,
            session,
            client: ctx.client,
            acr,
            grant: &grant,
            mappers,
            needs: &needs,
            organizations,
        },
    )
    .await?)
}

/// Whether the user consented to every granted scope shown on consent screens; `true` for
/// clients that ask for no consent.
pub(super) async fn consented(
    ctx: &GrantContext<'_>,
    user: &User,
    granted: &GrantedScopes,
) -> OAuthResult<bool> {
    if !ctx.client.consent_required {
        return Ok(true);
    }
    let given = ctx
        .tx
        .user_consents()
        .get(ctx.realm.context(), user.id, ctx.client.id)
        .await?
        .map(|consent| consent.scopes)
        .unwrap_or_default();
    Ok(granted
        .scopes()
        .iter()
        .filter(|scope| scope.consent_screen != ConsentScreen::Hidden)
        .all(|scope| given.contains(&scope.id)))
}

/// The enabled user `id`, unless tokens issued at `issued_at` were revoked for them, their
/// client or the realm.
pub(super) async fn active_user(
    ctx: &GrantContext<'_>,
    id: UserId,
    issued_at: Option<Timestamp>,
) -> OAuthResult<User> {
    let user = ctx
        .tx
        .users()
        .get(ctx.realm.context(), id)
        .await?
        .filter(|user| user.enabled)
        .ok_or(Reason::UserInactive)?;
    let revoked = issued_at.is_some_and(|issued_at| {
        [
            ctx.realm.tokens.revoked_before,
            ctx.client.revoked_before,
            user.revoked_before,
        ]
        .into_iter()
        .flatten()
        .any(|revoked_before| issued_at < revoked_before)
    });
    if revoked {
        Err(Reason::TokenRevoked.into())
    } else {
        Ok(user)
    }
}

/// Tokens bound to a user session: access token, a refresh token carrying `refresh_scope`,
/// and an ID token when `openid` was granted. Records the new refresh token on the client
/// session.
pub(super) struct SessionTokens<'a> {
    pub(super) user: &'a User,
    pub(super) session: &'a UserSession,
    pub(super) client_session: ClientSession,
    pub(super) scopes: &'a GrantedScopes,
    pub(super) refresh_scope: String,
    pub(super) acr: Option<&'a str>,
    pub(super) nonce: Option<&'a str>,
    /// See [`Issuance::requested_audience`].
    pub(super) requested_audience: Option<&'a BTreeSet<String>>,
}

impl SessionTokens<'_> {
    pub(super) async fn issue(self, ctx: &GrantContext<'_>) -> OAuthResult<TokenResponse> {
        let mappers = mappers(ctx.client, self.scopes);
        let subject = load_subject(
            ctx,
            self.user,
            Some(self.session),
            self.scopes,
            &mappers,
            self.acr,
            &OrganizationSelection::of(&self.client_session.notes),
        )
        .await?;
        let issuance = Issuance {
            realm: ctx.realm,
            subject: &subject,
            scopes: self.scopes,
            client_session: Some(&self.client_session),
            mappers: &mappers,
            registry: ctx.registry,
            requested_audience: self.requested_audience,
            confirmation: ctx.dpop,
        };
        let issuer = ctx.issuer;
        let access = issuer.access_token(&issuance)?;
        let refresh = issuer.refresh_token(&issuance, &self.client_session, self.refresh_scope)?;
        let id = if self.scopes.openid() {
            Some(issuer.id_token(&issuance, self.nonce, Some(&access.token), None)?)
        } else {
            None
        };
        ctx.tx
            .client_sessions()
            .put(ClientSession {
                refresh_tokens: RefreshTokenState {
                    latest: Some(refresh.claims.jti.clone()),
                    ..self.client_session.refresh_tokens
                },
                ..self.client_session
            })
            .await?;
        Ok(issuer.response(access, Some(refresh), id))
    }
}
