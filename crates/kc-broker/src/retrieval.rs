use chrono::TimeDelta;
use kc_model::{FederatedIdentity, IdentityProvider, Secret, UserId};

use crate::broker::{Broker, BrokerContext};
use crate::connector::TokenRefresh;
use crate::error::{BrokerErrorKind, BrokerResult};
use crate::tokens::ProviderTokens;
use crate::vocabulary::TOKEN_MIN_VALIDITY_SECS;

/// A user's tokens of a provider, as retrieving them finds them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StoredTokens {
    /// Tokens whose access token is valid, refreshed if it was about to expire.
    Current(ProviderTokens),
    /// The user's account is not linked to the provider.
    NotLinked,
    /// The provider's tokens of the user are not kept, or expired and were not refreshed.
    Expired,
}

impl Broker {
    /// The tokens `provider` issued for `user`, as their link keeps them. An access token
    /// expiring within [`TOKEN_MIN_VALIDITY_SECS`] is refreshed and the link keeps the result;
    /// a refresh the provider refuses clears the link's tokens.
    pub async fn stored_tokens(
        &self,
        ctx: BrokerContext<'_>,
        provider: &IdentityProvider,
        user: UserId,
    ) -> BrokerResult<StoredTokens> {
        let Some(link) = ctx
            .tx
            .federated_identities()
            .get(ctx.realm.context(), user, &provider.alias)
            .await?
        else {
            return Ok(StoredTokens::NotLinked);
        };
        let tokens = match &link.token {
            Some(stored) if provider.store_token => ProviderTokens::from_stored(stored)?,
            _ => return Ok(StoredTokens::Expired),
        };
        let now = ctx.issuer.now;
        if tokens.valid_after(now, TimeDelta::seconds(TOKEN_MIN_VALIDITY_SECS)) {
            return Ok(StoredTokens::Current(tokens));
        }
        let Some(refresh_token) = &tokens.refresh_token else {
            return Ok(StoredTokens::Expired);
        };
        let refreshed = self
            .connector(provider)?
            .refreshed(&TokenRefresh {
                provider,
                refresh_token,
                realm: ctx.issuer,
            })
            .await;
        match refreshed {
            Ok(Some(refreshed)) => {
                let tokens = tokens.refreshed_by(refreshed);
                keep(ctx, link, Some(tokens.stored()?)).await?;
                Ok(StoredTokens::Current(tokens))
            }
            Ok(None) => Ok(StoredTokens::Expired),
            Err(err) if err.kind() == BrokerErrorKind::Denied => {
                keep(ctx, link, None).await?;
                Ok(StoredTokens::Expired)
            }
            Err(err) => Err(err),
        }
    }
}

async fn keep(
    ctx: BrokerContext<'_>,
    link: FederatedIdentity,
    token: Option<Secret>,
) -> BrokerResult<()> {
    ctx.tx
        .federated_identities()
        .update(FederatedIdentity { token, ..link })
        .await?;
    Ok(())
}
