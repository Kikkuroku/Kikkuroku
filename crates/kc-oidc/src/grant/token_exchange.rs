use async_trait::async_trait;
use kc_model::vocabulary::separator::SPACE_DELIMITED;
use kc_model::{
    Audience, AudienceClaim, ClientIdentifier, ClientSession, GrantType, Mapping, ProtocolMapper,
    TokenTarget,
};

use super::pipeline::{load_subject, mappers, realm_scopes};
use super::{Grant, GrantContext};
use crate::endpoint::{EndpointContext, active_access_token};
use crate::error::{OAuthErrorKind, OAuthResult, Reason};
use crate::issue::{Issuance, TokenResponse};
use crate::params::Params;
use crate::scope::{GrantedScopes, ScopeRequest};
use crate::vocabulary::{exchanged_token_type, note, param};

/// Internal token exchange (RFC 8693): a confidential client in the audience of a user's access
/// token gets an access token of its own for the same user and session, optionally for another
/// client as audience and with narrower scopes.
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
        if !outside.is_empty() {
            return Err(Reason::ScopesOutsideGrant(outside).into());
        }
        let mappers: Vec<&ProtocolMapper> = mappers(ctx.client, &granted)
            .into_iter()
            .chain(audience.as_ref())
            .collect();
        let session = subject.session.as_ref().map(|(session, _)| session);
        let acr = subject
            .session
            .as_ref()
            .and_then(|(_, client_session)| client_session.notes.get(note::ACR))
            .map(String::as_str);
        let loaded = load_subject(ctx, &subject.user, session, &granted, &mappers, acr).await?;
        let bounds = session.map(|session| {
            ClientSession::new(session, ctx.client.id, ctx.issuer.now, session.expires_at)
        });
        let access = ctx.issuer.access_token(&Issuance {
            realm: ctx.realm,
            subject: &loaded,
            scopes: &granted,
            client_session: bounds.as_ref(),
            mappers: &mappers,
            registry: ctx.registry,
        })?;
        Ok(TokenResponse {
            issued_token_type: access_token_type,
            ..ctx.issuer.response(access, None, None)
        })
    }
}
