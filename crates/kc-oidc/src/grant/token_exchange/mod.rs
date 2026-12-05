use std::collections::BTreeSet;

use async_trait::async_trait;
use futures::{StreamExt, TryStreamExt, stream};
use kc_model::{ClientIdentifier, GrantType};

use self::delegation::delegated_actor;
use self::exchange::Exchange;
use self::impersonation::impersonate;
use self::requested::Requested;
use super::pipeline::{consented, granted_within};
use super::{Grant, GrantContext};
use crate::endpoint::{ActiveToken, EndpointContext, active};
use crate::error::{OAuthError, OAuthErrorKind, OAuthResult, Reason};
use crate::issue::TokenResponse;
use crate::params::Params;
use crate::restriction::{AudienceRestriction, requested_resources};
use crate::vocabulary::{exchanged_token_type, note, param};

mod acting;
mod delegation;
mod exchange;
mod impersonation;
mod refresh;
mod requested;

/// Internal token exchange (RFC 8693): a confidential client in the audience of a user's access
/// token gets tokens of its own for the same user and session: an access token by default,
/// optionally kept to requested audiences and resources and to narrower scopes, a refresh token
/// bound to the session when the client allows it, or an ID token. With `requested_subject`, a
/// client that allows impersonation gets a token for another user the token's user may act for.
/// With an `actor_token` of the delegate the subject token's `may_act` names, the client (then
/// also the subject token's holder) gets an access token naming the delegate in `act`.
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
            ctx.holds(bound)?;
        }
        let holder = actor.is_some() && subject.claims.client_id == ctx.client.client_id;
        if !holder && !subject.claims.aud.contains(ctx.client.client_id.as_str()) {
            return Err(Reason::SubjectTokenNotForClient.into());
        }
        let restriction = AudienceRestriction::default()
            .narrowed(requested_resources(params)?, ctx.client)?
            .with_clients(requested_audience(ctx, params).await?);
        let granted = granted_within(ctx, params, &subject).await?;
        if !consented(ctx, &subject.user, &granted).await? {
            return Err(Reason::ExchangeConsentMissing.into());
        }
        let requested_subject = params.get(param::REQUESTED_SUBJECT);
        if (requested_subject.is_some() || actor.is_some()) && requested != Requested::Access {
            return Err(Reason::UnsupportedTokenType.into());
        }
        let organizations = subject.organizations();
        let response = match (requested_subject, &actor) {
            (Some(_), Some(_)) => Err(Reason::DelegationWithImpersonation.into()),
            (Some(requested_subject), None) => {
                impersonate(ctx, &subject, &granted, &restriction, requested_subject).await
            }
            (None, actor) => {
                let exchange = Exchange {
                    user: &subject.user,
                    session: subject.session.as_ref().map(|(session, _)| session),
                    granted: &granted,
                    acr: acr(&subject),
                    restriction: &restriction,
                    actor: actor.as_ref(),
                    organizations: &organizations,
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
/// The client ids of the `audience` parameters; each has to be an enabled client.
async fn requested_audience(
    ctx: &GrantContext<'_>,
    params: &Params,
) -> OAuthResult<BTreeSet<String>> {
    stream::iter(params.values(param::AUDIENCE))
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
}

/// The `acr` of the login behind the subject token.
fn acr(subject: &ActiveToken) -> Option<&str> {
    subject
        .session
        .as_ref()
        .and_then(|(_, client_session)| client_session.notes.get(note::ACR))
        .map(String::as_str)
}
