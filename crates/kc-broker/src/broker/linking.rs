use kc_model::{IdentityProvider, User};

use crate::accounts;
use crate::error::BrokerResult;
use crate::identity::BrokeredIdentity;

use super::{Broker, BrokerContext, Refusal};

impl Broker {
    /// Links `identity` to the account of `user` and keeps it in sync, unless it is disabled
    /// or either side is linked elsewhere; an identity linked to `user` already stays as it is.
    pub async fn link_identity(
        &self,
        ctx: BrokerContext<'_>,
        provider: &IdentityProvider,
        identity: &BrokeredIdentity,
        user: User,
    ) -> BrokerResult<Result<User, Refusal>> {
        let identity = &identity.clone().kept_by(provider);
        match accounts::linked(ctx.tx, ctx.realm, identity).await? {
            Some(linked) if linked.id == user.id => return Ok(Ok(user)),
            Some(_) => return Ok(Err(Refusal::AlreadyLinked)),
            None => {}
        }
        if !user.enabled {
            return Ok(Err(Refusal::UserDisabled));
        }
        if accounts::link_of(ctx.tx, ctx.realm, identity, &user)
            .await?
            .is_some()
        {
            return Ok(Err(Refusal::AlreadyLinked));
        }
        self.link(ctx, provider, identity, user).await.map(Ok)
    }

    /// Links `identity` to the account of `user` and keeps it in sync.
    async fn link(
        &self,
        ctx: BrokerContext<'_>,
        provider: &IdentityProvider,
        identity: &BrokeredIdentity,
        user: User,
    ) -> BrokerResult<User> {
        accounts::link(ctx.tx, ctx.realm, identity, &user).await?;
        let mappers = self.mappers_of(ctx, provider).await?;
        self.synchronize(ctx, provider, &mappers, identity, user)
            .await
    }
}
