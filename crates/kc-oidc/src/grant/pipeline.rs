use std::collections::BTreeSet;
use std::time::Duration;

use chrono::TimeDelta;
use kc_core::effective_roles;
use kc_model::vocabulary::separator::SPACE_DELIMITED;
use kc_model::{
    Client, ClientScope, ClientScopeId, ClientSession, ConsentScreen, ProtocolMapper, ScopeBinding,
    Timestamp, User, UserId, UserSession, UserSessionId,
};

use super::GrantContext;
use crate::access::granted_roles;
use crate::claims::{RoleGrant, SubjectRequest, TokenSubject};
use crate::endpoint::ActiveToken;
use crate::error::{OAuthResult, Reason};
use crate::impersonation::as_mapped;
use crate::impersonation::still_open;
use crate::issue::{Issuance, TokenResponse};
use crate::organization::OrganizationSelection;
use crate::params::Params;
use crate::restriction::{AudienceRestriction, requested_resources};
use crate::scope::{GrantedScopes, ScopeRequest};
use crate::vocabulary::param;

/// Mappers of the granted scopes, then the client's own.
pub fn mappers<'a>(client: &'a Client, scopes: &'a GrantedScopes) -> Vec<&'a ProtocolMapper> {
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

/// The token subject for `user`: the user's roles and those role mappers add, as far as the
/// client and scopes let them into tokens, and whatever the mappers read.
pub async fn load_subject(
    ctx: &GrantContext<'_>,
    user: &User,
    session: Option<&UserSession>,
    scopes: &GrantedScopes,
    mappers: &[&ProtocolMapper],
    acr: Option<&str>,
    organizations: &OrganizationSelection,
) -> OAuthResult<TokenSubject> {
    let realm = ctx.realm.context();
    let noted = match session {
        Some(session) => as_mapped(ctx.tx, realm, session, ctx.issuer.now).await?,
        None => None,
    };
    let session = noted.as_ref().or(session);
    let effective = effective_roles(ctx.tx, realm, user.id).await?;
    let mapped = ctx
        .registry
        .map_roles(mappers.iter().copied(), RoleGrant::new(effective));
    let grant = RoleGrant {
        roles: granted_roles(ctx.tx, realm, ctx.client, scopes, mapped.roles).await?,
        ..mapped
    };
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

/// The live user session `id`; one someone else acts in only while they still do.
pub(super) async fn live_session(
    ctx: &GrantContext<'_>,
    id: UserSessionId,
) -> OAuthResult<UserSession> {
    let now = ctx.issuer.now;
    let realm = ctx.realm.context();
    let session = ctx
        .tx
        .user_sessions()
        .get(realm, id, now)
        .await?
        .ok_or(Reason::SessionExpired)?;
    let open = still_open(ctx.tx, realm, &session, now).await?;
    let foreign = session
        .impersonated_by
        .as_ref()
        .filter(|impersonation| impersonation.realm_within(realm).tenant() != realm.tenant());
    let acting = match foreign {
        Some(impersonation) => ctx.accounts.acts(impersonation, session.id, now).await,
        None => open,
    };
    if acting {
        Ok(session)
    } else {
        Err(Reason::SessionExpired.into())
    }
}

/// The enabled user `id` whose account still stands, unless tokens issued at `issued_at` were
/// revoked for them, their client or the realm.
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
    if !ctx.accounts.current(ctx.realm, &user, ctx.issuer.now).await {
        return Err(Reason::UserInactive.into());
    }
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
    /// What the access token keeps to; see [`Issuance::requested_audience`].
    pub(super) restriction: AudienceRestriction,
    /// What the refresh token remembers of the grant.
    pub(super) refresh_restriction: AudienceRestriction,
    /// The family the refresh token continues; none starts one.
    pub(super) family: Option<String>,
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
        let confirmation = ctx.confirmation();
        let issuance = Issuance {
            tx: ctx.tx,
            realm: ctx.realm,
            subject: &subject,
            scopes: self.scopes,
            client_session: Some(&self.client_session),
            mappers: &mappers,
            registry: ctx.registry,
            requested_audience: &self.restriction,
            confirmation: confirmation.as_ref(),
            actor: None,
        };
        let issuer = ctx.issuer;
        let access = issuer.access_token(&issuance).await?;
        let refresh = issuer.refresh_token(
            &issuance,
            &self.client_session,
            self.refresh_scope,
            self.refresh_restriction,
            self.family.as_deref(),
        )?;
        let id = if self.scopes.openid() {
            Some(
                issuer
                    .id_token(&issuance, self.nonce, Some(&access.token), None)
                    .await?,
            )
        } else {
            None
        };
        ctx.tx
            .client_sessions()
            .put(ClientSession {
                refresh_tokens: self
                    .client_session
                    .refresh_tokens
                    .clone()
                    .issued(&refresh.claims.fam, &refresh.claims.jti),
                ..self.client_session
            })
            .await?;
        Ok(issuer.response(access, Some(refresh), id))
    }
}

/// Tokens of the client's part of the user session `id`, which the user approved out of band
/// (device authorization, backchannel authentication) for `scope` and the `granted` resources,
/// narrowed to the resources the token request asks for. The scopes are those `scope` grants
/// the client, as far as its session still holds them.
pub(super) async fn approved_tokens(
    ctx: &GrantContext<'_>,
    params: &Params,
    id: UserSessionId,
    scope: Option<&str>,
    granted: AudienceRestriction,
) -> OAuthResult<TokenResponse> {
    let restriction = granted.narrowed(requested_resources(params)?, ctx.client)?;
    let now = ctx.issuer.now;
    let context = ctx.realm.context();
    let session = live_session(ctx, id).await?;
    let user = active_user(ctx, session.user_id, None).await?;
    let client_session = ctx
        .tx
        .client_sessions()
        .get(context, session.id, ctx.client.id, now)
        .await?
        .ok_or(Reason::SessionExpired)?;
    let scopes = GrantedScopes::grant(
        ctx.client,
        realm_scopes(ctx).await?,
        &ScopeRequest::parse(scope),
    )?
    .within(&client_session.scopes);
    SessionTokens {
        user: &user,
        session: &session,
        client_session,
        refresh_scope: scopes.scope_claim(),
        scopes: &scopes,
        acr: None,
        nonce: None,
        restriction,
        refresh_restriction: granted,
        family: None,
    }
    .issue(ctx)
    .await
}

/// The answer to a poll at `now` of a request the user has not decided yet: `slow_down` when
/// the poll before it came less than `interval` earlier.
pub(super) fn pending_answer(
    polled_at: Option<Timestamp>,
    interval: Duration,
    now: Timestamp,
) -> OAuthResult<Reason> {
    let interval = TimeDelta::from_std(interval).map_err(|_| Reason::Internal)?;
    let early = polled_at.is_some_and(|polled_at| now.signed_duration_since(polled_at) < interval);
    Ok(if early {
        Reason::SlowDown
    } else {
        Reason::AuthorizationPending
    })
}

/// The scopes `params` ask for, all within the scopes `subject` holds: a scope shown in
/// `scope` claims has to be named in the subject token's, and one never shown there has to be
/// a default scope of the requesting client or among the scopes the subject token's grant
/// held.
pub(super) async fn granted_within(
    ctx: &GrantContext<'_>,
    params: &Params,
    subject: &ActiveToken,
) -> OAuthResult<GrantedScopes> {
    let granted = GrantedScopes::grant(
        ctx.client,
        realm_scopes(ctx).await?,
        &ScopeRequest::parse(params.get(param::SCOPE)),
    )?;
    let named: Vec<&str> = subject.claims.scope.split(SPACE_DELIMITED).collect();
    let held = held_scopes(subject);
    let default = |scope: &ClientScope| {
        ctx.client.client_scopes.get(&scope.id) == Some(&ScopeBinding::Default)
    };
    let outside: Vec<String> = granted
        .scopes()
        .iter()
        .filter(|scope| {
            if scope.include_in_token_scope {
                !named.contains(&scope.name.as_str())
            } else {
                !default(scope) && !held.contains(&scope.id)
            }
        })
        .map(|scope| scope.name.to_string())
        .collect();
    if outside.is_empty() {
        Ok(granted)
    } else {
        Err(Reason::ScopesOutsideGrant(outside).into())
    }
}

/// The client scopes the grant behind `subject` held: its client session's, or for a token
/// without a session the default scopes of its client.
fn held_scopes(subject: &ActiveToken) -> BTreeSet<ClientScopeId> {
    match &subject.session {
        Some((_, client_session)) => client_session.scopes.clone(),
        None => subject
            .client
            .client_scopes
            .iter()
            .filter(|(_, binding)| **binding == ScopeBinding::Default)
            .map(|(id, _)| *id)
            .collect(),
    }
}
