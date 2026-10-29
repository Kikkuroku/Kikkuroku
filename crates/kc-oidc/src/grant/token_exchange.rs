use std::collections::BTreeSet;

use async_trait::async_trait;
use futures::{StreamExt, TryStreamExt, stream};
use kc_core::{built_in_client_role, client_session_expiry, effective_roles};
use kc_model::vocabulary::separator::SPACE_DELIMITED;
use kc_model::vocabulary::{management, scope};
use kc_model::{
    Client, ClientIdentifier, ClientSession, ConsentScreen, ExchangedRefreshTokens, GrantType,
    Impersonation, ImpersonationExchange, ProtocolMapper, SessionKind, TokenTarget, User, UserId,
    UserSession, UserSessionId, Username,
};

use super::pipeline::{SessionTokens, load_subject, mappers, realm_scopes};
use super::{Grant, GrantContext};
use crate::claims::TokenSubject;
use crate::endpoint::{ActiveToken, EndpointContext, active};
use crate::error::{OAuthError, OAuthErrorKind, OAuthResult, Reason};
use crate::issue::{Issuance, TokenResponse};
use crate::organization::OrganizationSelection;
use crate::params::Params;
use crate::scope::{GrantedScopes, ScopeRequest};
use crate::token::Actor;
use crate::vocabulary::{NOT_APPLICABLE, dpop, exchanged_token_type, note, param};

/// Internal token exchange (RFC 8693): a confidential client in the audience of a user's access
/// token gets tokens of its own for the same user and session: an access token by default,
/// optionally kept to requested audiences and narrower scopes, a refresh token bound to the
/// session when the client allows it, or an ID token. With `requested_subject`, a client that
/// allows impersonation gets a token for another user the token's user may act for. With an
/// `actor_token` of the delegate the subject token's `may_act` names, the client (then also
/// the subject token's holder) gets an access token naming the delegate in `act`.
#[derive(Debug, Clone, Copy, Default)]
pub struct TokenExchangeGrant;

/// The token an exchange asks for (`requested_token_type`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Requested {
    Access,
    Refresh,
    Id,
}

impl Requested {
    /// Refresh tokens only for clients that use them and allow them from exchanges.
    fn of(client: &Client, params: &Params) -> OAuthResult<Self> {
        let refreshable = client.oidc().is_some_and(|settings| {
            settings.exchanged_refresh_tokens == ExchangedRefreshTokens::SameSession
                && settings.grant_types.contains(&GrantType::RefreshToken)
        });
        match params.get(param::REQUESTED_TOKEN_TYPE) {
            None | Some(exchanged_token_type::ACCESS_TOKEN) => Ok(Self::Access),
            Some(exchanged_token_type::ID_TOKEN) => Ok(Self::Id),
            Some(exchanged_token_type::REFRESH_TOKEN) if refreshable => Ok(Self::Refresh),
            Some(_) => Err(Reason::UnsupportedTokenType.into()),
        }
    }

    const fn token_type(self) -> &'static str {
        match self {
            Self::Access => exchanged_token_type::ACCESS_TOKEN,
            Self::Refresh => exchanged_token_type::REFRESH_TOKEN,
            Self::Id => exchanged_token_type::ID_TOKEN,
        }
    }
}

/// What an exchange issues tokens for.
struct Exchange<'a> {
    user: &'a User,
    session: Option<&'a UserSession>,
    granted: &'a GrantedScopes,
    acr: Option<&'a str>,
    audience: Option<&'a BTreeSet<String>>,
    /// The delegate acting for `user`.
    actor: Option<&'a Actor>,
}

#[async_trait]
impl Grant for TokenExchangeGrant {
    fn grant_type(&self) -> GrantType {
        GrantType::TokenExchange
    }

    async fn exchange(
        &self,
        ctx: &GrantContext<'_>,
        params: &Params,
    ) -> OAuthResult<TokenResponse> {
        if ctx.client.is_public() {
            return Err(Reason::PublicClientCredentialsGrant.into());
        }
        if params.require(param::SUBJECT_TOKEN_TYPE)? != exchanged_token_type::ACCESS_TOKEN {
            return Err(Reason::UnsupportedTokenType.into());
        }
        let requested = Requested::of(ctx.client, params)?;
        let endpoint = EndpointContext {
            tx: ctx.tx,
            realm: ctx.realm,
            issuer: ctx.issuer,
            registry: ctx.registry,
        };
        let subject = active(&endpoint, params.require(param::SUBJECT_TOKEN)?)
            .await
            .map_err(|err| {
                if err.kind() == OAuthErrorKind::InvalidToken {
                    Reason::InvalidSubjectToken.into()
                } else {
                    err
                }
            })?;
        let actor = match params.get(param::ACTOR_TOKEN) {
            Some(token) => Some(delegated_actor(ctx, &endpoint, params, &subject, token).await?),
            None if subject.claims.act.is_some() || subject.claims.may_act.is_some() => {
                return Err(Reason::DelegatedSubjectToken.into());
            }
            None => None,
        };
        if let Some(bound) = &subject.claims.cnf {
            if subject.claims.client_id != ctx.client.client_id {
                return Err(Reason::ForeignBoundSubjectToken.into());
            }
            if ctx.dpop != Some(bound) {
                return Err(Reason::InvalidDpopProof(dpop::KEY_MISMATCH).into());
            }
        }
        let holder = actor.is_some() && subject.claims.client_id == ctx.client.client_id;
        if !holder && !subject.claims.aud.contains(ctx.client.client_id.as_str()) {
            return Err(Reason::SubjectTokenNotForClient.into());
        }
        let audience = requested_audience(ctx, params).await?;
        let granted = granted_within(ctx, params, &subject).await?;
        consented(ctx, &subject.user, &granted).await?;
        let requested_subject = params.get(param::REQUESTED_SUBJECT);
        if (requested_subject.is_some() || actor.is_some()) && requested != Requested::Access {
            return Err(Reason::UnsupportedTokenType.into());
        }
        let response = match (requested_subject, &actor) {
            (Some(_), Some(_)) => Err(Reason::DelegationWithImpersonation.into()),
            (Some(requested_subject), None) => {
                impersonate(
                    ctx,
                    &subject,
                    &granted,
                    audience.as_ref(),
                    requested_subject,
                )
                .await
            }
            (None, actor) => {
                let exchange = Exchange {
                    user: &subject.user,
                    session: subject.session.as_ref().map(|(session, _)| session),
                    granted: &granted,
                    acr: acr(&subject),
                    audience: audience.as_ref(),
                    actor: actor.as_ref(),
                };
                match requested {
                    Requested::Access => exchange.access_token(ctx).await,
                    Requested::Id => exchange.id_token(ctx).await,
                    Requested::Refresh => exchange.refreshable(ctx).await,
                }
            }
        };
        response.map(|response| TokenResponse {
            issued_token_type: Some(requested.token_type()),
            ..response
        })
    }
}

/// Who acts for the subject in a delegation: the user of `token`, an access token issued to the
/// requesting client or naming it as audience. The subject token's `may_act` has to name that
/// user, and its `client_id`, if any, both the actor token's holder and the requesting client.
/// The actor keeps the `act` of their own token.
async fn delegated_actor(
    ctx: &GrantContext<'_>,
    endpoint: &EndpointContext<'_>,
    params: &Params,
    subject: &ActiveToken,
    token: &str,
) -> OAuthResult<Actor> {
    if params.require(param::ACTOR_TOKEN_TYPE)? != exchanged_token_type::ACCESS_TOKEN {
        return Err(Reason::UnsupportedTokenType.into());
    }
    let actor = active(endpoint, token).await.map_err(|err| {
        if err.kind() == OAuthErrorKind::InvalidToken {
            Reason::InvalidActorToken.into()
        } else {
            err
        }
    })?;
    let holder = actor.claims.client_id == ctx.client.client_id;
    if let Some(bound) = &actor.claims.cnf {
        if !holder {
            return Err(Reason::ActorTokenNotForClient.into());
        }
        if ctx.dpop != Some(bound) {
            return Err(Reason::InvalidDpopProof(dpop::KEY_MISMATCH).into());
        }
    }
    if !holder && !actor.claims.aud.contains(ctx.client.client_id.as_str()) {
        return Err(Reason::ActorTokenNotForClient.into());
    }
    let may_act = subject
        .claims
        .may_act
        .as_ref()
        .ok_or(Reason::ActorNotAllowed)?;
    let allowed = may_act.sub == actor.user.id
        && actor.user.id != subject.user.id
        && may_act.client_id.as_ref().is_none_or(|client_id| {
            *client_id == actor.claims.client_id && *client_id == ctx.client.client_id
        });
    if !allowed {
        return Err(Reason::ActorNotAllowed.into());
    }
    Ok(Actor {
        sub: may_act.sub,
        client_id: may_act.client_id.clone(),
        act: actor.claims.act.map(Box::new),
    })
}

/// The client ids of the `audience` parameters; each has to be an enabled client.
async fn requested_audience(
    ctx: &GrantContext<'_>,
    params: &Params,
) -> OAuthResult<Option<BTreeSet<String>>> {
    let named = params.values(param::AUDIENCE);
    if named.is_empty() {
        return Ok(None);
    }
    stream::iter(named)
        .then(|raw| async move {
            let id = ClientIdentifier::parse(raw).map_err(|_| Reason::InvalidAudience)?;
            ctx.tx
                .clients()
                .get_by_client_id(ctx.realm.context(), &id)
                .await?
                .filter(|client| client.enabled)
                .map(|_| id.to_string())
                .ok_or_else(|| OAuthError::from(Reason::InvalidAudience))
        })
        .try_collect()
        .await
        .map(Some)
}

/// Refused when the client asks for consent and the user has not consented to every granted
/// scope shown on consent screens.
async fn consented(
    ctx: &GrantContext<'_>,
    user: &User,
    granted: &GrantedScopes,
) -> OAuthResult<()> {
    if !ctx.client.consent_required {
        return Ok(());
    }
    let given = ctx
        .tx
        .user_consents()
        .get(ctx.realm.context(), user.id, ctx.client.id)
        .await?
        .map(|consent| consent.scopes)
        .unwrap_or_default();
    let missing = granted
        .scopes()
        .iter()
        .filter(|scope| scope.consent_screen != ConsentScreen::Hidden)
        .any(|scope| !given.contains(&scope.id));
    if missing {
        Err(Reason::ExchangeConsentMissing.into())
    } else {
        Ok(())
    }
}

/// The requested scopes, refused when they go beyond the subject token's.
async fn granted_within(
    ctx: &GrantContext<'_>,
    params: &Params,
    subject: &ActiveToken,
) -> OAuthResult<GrantedScopes> {
    let granted = GrantedScopes::grant(
        ctx.client,
        realm_scopes(ctx).await?,
        &ScopeRequest::parse(params.get(param::SCOPE)),
    )?;
    let held: Vec<&str> = subject.claims.scope.split(SPACE_DELIMITED).collect();
    let outside: Vec<String> = granted
        .scopes()
        .iter()
        .filter(|scope| scope.include_in_token_scope && !held.contains(&scope.name.as_str()))
        .map(|scope| scope.name.to_string())
        .collect();
    if outside.is_empty() {
        Ok(granted)
    } else {
        Err(Reason::ScopesOutsideGrant(outside).into())
    }
}

fn acr(subject: &ActiveToken) -> Option<&str> {
    subject
        .session
        .as_ref()
        .and_then(|(_, client_session)| client_session.notes.get(note::ACR))
        .map(String::as_str)
}

/// Starts acting for the requested user in a new session bound to the actor's, ending the
/// actor's previous impersonation; requesting oneself only ends it. Unknown, disabled and
/// forbidden subjects are refused alike.
async fn impersonate(
    ctx: &GrantContext<'_>,
    subject: &ActiveToken,
    granted: &GrantedScopes,
    audience: Option<&BTreeSet<String>>,
    requested: &str,
) -> OAuthResult<TokenResponse> {
    let allowed = ctx
        .client
        .oidc()
        .is_some_and(|settings| settings.impersonation == ImpersonationExchange::Enabled);
    if !allowed {
        return Err(Reason::ImpersonationDisabled.into());
    }
    let refused = || OAuthError::from(Reason::ImpersonationRefused);
    let actor = &subject.user;
    let actor_session = subject
        .session
        .as_ref()
        .map(|(session, _)| session)
        .filter(|session| session.impersonated_by.is_none())
        .ok_or_else(refused)?;
    let realm = ctx.realm.context();
    let impersonation_role = built_in_client_role(
        ctx.realm.id,
        management::CLIENT_ID,
        management::role::IMPERSONATION,
    );
    if !effective_roles(ctx.tx, realm, actor.id)
        .await?
        .contains(&impersonation_role)
    {
        return Err(refused());
    }
    let target = requested_user(ctx, requested)
        .await?
        .filter(|user| user.enabled && !user.is_service_account())
        .ok_or_else(refused)?;
    if let Some(previous) = actor_session.impersonating {
        ctx.tx.user_sessions().delete(realm, previous).await?;
    }
    if target.id == actor.id {
        let ended = ctx
            .tx
            .user_sessions()
            .update(actor_session.clone().with_impersonating(None))
            .await?;
        return Exchange {
            user: actor,
            session: Some(&ended),
            granted,
            acr: acr(subject),
            audience,
            actor: None,
        }
        .access_token(ctx)
        .await;
    }
    let now = ctx.issuer.now;
    let session = ctx
        .tx
        .user_sessions()
        .create(
            UserSession::new(
                UserSessionId::generate(),
                realm,
                target.id,
                SessionKind::Online,
                now,
                actor_session.expires_at,
            )
            .with_impersonated_by(Impersonation {
                actor: actor.id,
                actor_session: actor_session.id,
            }),
        )
        .await?;
    ctx.tx
        .client_sessions()
        .put(ClientSession {
            scopes: granted.ids(),
            ..ClientSession::new(&session, ctx.client.id, now, session.expires_at)
        })
        .await?;
    ctx.tx
        .user_sessions()
        .update(actor_session.clone().with_impersonating(Some(session.id)))
        .await?;
    Exchange {
        user: &target,
        session: Some(&session),
        granted,
        acr: None,
        audience,
        actor: None,
    }
    .access_token(ctx)
    .await
}

/// The user a `requested_subject` names: an id or a username.
async fn requested_user(ctx: &GrantContext<'_>, requested: &str) -> OAuthResult<Option<User>> {
    let realm = ctx.realm.context();
    let found = match (requested.parse::<UserId>(), Username::parse(requested)) {
        (Ok(id), _) => ctx.tx.users().get(realm, id).await?,
        (Err(_), Ok(username)) => ctx.tx.users().get_by_username(realm, &username).await?,
        (Err(_), Err(_)) => None,
    };
    Ok(found)
}

impl Exchange<'_> {
    /// The subject of the tokens; refused when the client's access token would not have every
    /// requested audience.
    async fn subject(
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
            &OrganizationSelection::Unrestricted,
        )
        .await?;
        if let Some(requested) = self.audience {
            let (_, available) = ctx
                .registry
                .map_claims(mappers.iter().copied(), TokenTarget::AccessToken, &loaded)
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

    async fn access_token(&self, ctx: &GrantContext<'_>) -> OAuthResult<TokenResponse> {
        let mappers = mappers(ctx.client, self.granted);
        let subject = self.subject(ctx, &mappers).await?;
        let bounds = self.bounds(ctx);
        let access = ctx.issuer.access_token(&Issuance {
            realm: ctx.realm,
            subject: &subject,
            scopes: self.granted,
            client_session: bounds.as_ref(),
            mappers: &mappers,
            registry: ctx.registry,
            requested_audience: self.audience,
            confirmation: ctx.dpop,
            actor: self.actor,
        })?;
        Ok(ctx.issuer.response(access, None, None))
    }

    /// An ID token in place of the access token, of no token type (RFC 8693 section 2.2.1).
    async fn id_token(&self, ctx: &GrantContext<'_>) -> OAuthResult<TokenResponse> {
        let mappers = mappers(ctx.client, self.granted);
        let subject = self.subject(ctx, &mappers).await?;
        let bounds = self.bounds(ctx);
        let id = ctx.issuer.id_token(
            &Issuance {
                realm: ctx.realm,
                subject: &subject,
                scopes: self.granted,
                client_session: bounds.as_ref(),
                mappers: &mappers,
                registry: ctx.registry,
                requested_audience: self.audience,
                confirmation: ctx.dpop,
                actor: self.actor,
            },
            None,
            None,
            None,
        )?;
        Ok(TokenResponse {
            expires_in: (id.claims.exp - ctx.issuer.now.timestamp()).max(0),
            access_token: id.token,
            token_type: NOT_APPLICABLE,
            refresh_token: None,
            refresh_expires_in: None,
            id_token: None,
            scope: self.granted.scope_claim(),
            issued_token_type: None,
        })
    }

    /// Access and refresh tokens through the client's session in the subject token's online
    /// session, which takes the exchange's scopes.
    async fn refreshable(&self, ctx: &GrantContext<'_>) -> OAuthResult<TokenResponse> {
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
        let client_session = ClientSession {
            scopes: self.granted.ids(),
            ..existing.map_or_else(
                || ClientSession::new(session, ctx.client.id, now, expires_at),
                |current| current.refreshed(now, expires_at),
            )
        };
        SessionTokens {
            user: self.user,
            session,
            client_session,
            scopes: self.granted,
            refresh_scope: self.granted.scope_claim(),
            acr: self.acr,
            nonce: None,
            requested_audience: self.audience,
        }
        .issue(ctx)
        .await
    }
}
