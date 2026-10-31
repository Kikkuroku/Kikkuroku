use kc_broker::{BrokerContext, ProviderTokens, StoredTokens};
use kc_model::{Alias, Client};
use kc_oidc::endpoint::{ActiveToken, EndpointContext};
use kc_oidc::{OAuthError, OAuthResult, Reason};

use crate::service::LoginService;

impl LoginService {
    /// The tokens the identity provider `alias` issued for the user of the active `token`, for
    /// the authenticated `client` to call the provider with: only a confidential client allowed
    /// to retrieve the provider's tokens, with a token issued to or meant for it, gets them. A
    /// refused refresh clears the stored tokens, and the
    /// [`ProviderTokenExpired`](kc_oidc::OAuthErrorKind::ProviderTokenExpired) error keeps
    /// that write.
    pub async fn provider_tokens(
        &self,
        ctx: &EndpointContext<'_>,
        client: &Client,
        alias: &Alias,
        token: &ActiveToken,
    ) -> OAuthResult<ProviderTokens> {
        if client.is_public() {
            return Err(Reason::PublicClientProviderTokens.into());
        }
        let allowed = client
            .oidc()
            .is_some_and(|settings| settings.stored_token_providers.contains(alias));
        if !allowed {
            return Err(Reason::ProviderTokensNotAllowed.into());
        }
        let meant_for_client =
            token.client.id == client.id || token.claims.aud.contains(client.client_id.as_str());
        if !meant_for_client {
            return Err(Reason::ClientOutsideAudience.into());
        }
        let provider = ctx
            .tx
            .identity_providers()
            .get_by_alias(ctx.realm.context(), alias)
            .await?
            .filter(|provider| provider.enabled)
            .ok_or(Reason::UnknownIdentityProvider)?;
        let context = BrokerContext {
            tx: ctx.tx,
            realm: ctx.realm,
            issuer: ctx.issuer,
        };
        let stored = self
            .broker
            .stored_tokens(context, &provider, token.user.id)
            .await
            .map_err(|err| {
                if err.is_infrastructure() {
                    tracing::error!(error = %err, "retrieving stored provider tokens failed");
                    OAuthError::from(Reason::Internal)
                } else {
                    tracing::warn!(kind = ?err.kind(), error = %err, "refreshing provider tokens failed");
                    OAuthError::from(Reason::ProviderUnavailable)
                }
            })?;
        match stored {
            StoredTokens::Current(tokens) => Ok(tokens),
            StoredTokens::NotLinked => Err(Reason::NotLinked.into()),
            StoredTokens::Expired => Err(Reason::ProviderTokenExpired.into()),
        }
    }
}
