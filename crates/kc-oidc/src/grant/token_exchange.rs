use async_trait::async_trait;
use kc_core::{built_in_client_role, effective_roles};
use kc_model::vocabulary::management;
use kc_model::vocabulary::separator::SPACE_DELIMITED;
use kc_model::{
    Audience, AudienceClaim, ClientIdentifier, ClientSession, GrantType, Impersonation,
    ImpersonationExchange, Mapping, ProtocolMapper, SessionKind, TokenTarget, User, UserId,
    UserSession, UserSessionId, Username,
};

use super::pipeline::{load_subject, mappers, realm_scopes};
use super::{Grant, GrantContext};
use crate::endpoint::{ActiveToken, EndpointContext, active_access_token};
use crate::error::{OAuthError, OAuthErrorKind, OAuthResult, Reason};
use crate::issue::{Issuance, TokenResponse};
use crate::organization::OrganizationSelection;
use crate::params::Params;
use crate::scope::{GrantedScopes, ScopeRequest};
use crate::vocabulary::{exchanged_token_type, note, param};

/// Internal token exchange (RFC 8693): a confidential client in the audience of a user's access
/// token gets an access token of its own for the same user and session, optionally for another
/// client as audience and with narrower scopes. With `requested_subject`, a client that allows
/// impersonation gets a token for another user the token's user may act for.
#[derive(Debug, Clone, Copy, Default)]
pub struct TokenExchangeGrant;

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
        let access_token_type = Some(exchanged_token_type::ACCESS_TOKEN);
        if Some(params.require(param::SUBJECT_TOKEN_TYPE)?) != access_token_type
            || params
                .get(param::REQUESTED_TOKEN_TYPE)
                .is_some_and(|requested| Some(requested) != access_token_type)
        {
            return Err(Reason::UnsupportedTokenType.into());
        }
        let endpoint = EndpointContext {
            tx: ctx.tx,
            realm: ctx.realm,
            issuer: ctx.issuer,
            registry: ctx.registry,
        };
        let subject = active_access_token(&endpoint, params.require(param::SUBJECT_TOKEN)?)
            .await
            .map_err(|err| {
                if err.kind() == OAuthErrorKind::InvalidToken {
                    Reason::InvalidSubjectToken.into()
                } else {
                    err
                }
            })?;
        if !subject.claims.aud.contains(ctx.client.client_id.as_str()) {
            return Err(Reason::SubjectTokenNotForClient.into());
        }
        let granted = granted_within(ctx, params, &subject).await?;
        let response = if let Some(requested) = params.get(param::REQUESTED_SUBJECT) {
            impersonate(ctx, params, &subject, &granted, requested).await
        } else {
            let session = subject.session.as_ref().map(|(session, _)| session);
            issue(ctx, params, &granted, &subject.user, session, acr(&subject)).await
        };
        response.map(|response| TokenResponse {
            issued_token_type: access_token_type,
            ..response
        })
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
    params: &Params,
    subject: &ActiveToken,
    granted: &GrantedScopes,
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
        return issue(ctx, params, granted, actor, Some(&ended), acr(subject)).await;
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
    issue(ctx, params, granted, &target, Some(&session), None).await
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

/// An access token of the client for `user` in `session`.
async fn issue(
    ctx: &GrantContext<'_>,
    params: &Params,
    granted: &GrantedScopes,
    user: &User,
    session: Option<&UserSession>,
    acr: Option<&str>,
) -> OAuthResult<TokenResponse> {
    let audience = match params.get(param::AUDIENCE) {
        Some(raw) => {
            let id = ClientIdentifier::parse(raw).map_err(|_| Reason::InvalidAudience)?;
            let target = ctx
                .tx
                .clients()
                .get_by_client_id(ctx.realm.context(), &id)
                .await?
                .filter(|client| client.enabled)
                .ok_or(Reason::InvalidAudience)?;
            Some(ProtocolMapper::new(
                Mapping::Audience(AudienceClaim {
                    audience: Audience::Client(target.id),
                }),
                [
                    TokenTarget::AccessToken,
                    TokenTarget::LightweightAccessToken,
                ],
            ))
        }
        None => None,
    };
    let mappers: Vec<&ProtocolMapper> = mappers(ctx.client, granted)
        .into_iter()
        .chain(audience.as_ref())
        .collect();
    let loaded = load_subject(
        ctx,
        user,
        session,
        granted,
        &mappers,
        acr,
        &OrganizationSelection::Unrestricted,
    )
    .await?;
    let bounds = session.map(|session| {
        ClientSession::new(session, ctx.client.id, ctx.issuer.now, session.expires_at)
    });
    let access = ctx.issuer.access_token(&Issuance {
        realm: ctx.realm,
        subject: &loaded,
        scopes: granted,
        client_session: bounds.as_ref(),
        mappers: &mappers,
        registry: ctx.registry,
    })?;
    Ok(ctx.issuer.response(access, None, None))
}
