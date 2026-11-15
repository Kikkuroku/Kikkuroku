use kc_model::{
    AdminRoleMapping, IdentityProvider, IdentityProviderMapper, StringMap, SyncMode, User,
};

use crate::accounts;
use crate::error::BrokerResult;
use crate::identity::BrokeredIdentity;
use crate::mapper::{MappedUser, MapperPhase, session_notes, without_admin_roles};
use crate::profile::updated_user;

use super::{Broker, BrokerContext};

impl Broker {
    /// The user session notes of `provider`'s mappers.
    pub async fn session_notes(
        &self,
        ctx: BrokerContext<'_>,
        provider: &IdentityProvider,
    ) -> BrokerResult<StringMap> {
        Ok(session_notes(&self.mappers_of(ctx, provider).await?))
    }

    /// What `provider`'s mappers make of `base` in `phase`, without the realm's admin roles
    /// unless the provider may grant them.
    pub(super) async fn mapped(
        &self,
        ctx: BrokerContext<'_>,
        provider: &IdentityProvider,
        mappers: &[IdentityProviderMapper],
        phase: MapperPhase,
        base: MappedUser,
        identity: &BrokeredIdentity,
    ) -> BrokerResult<MappedUser> {
        let mapped = self
            .mappers
            .map(ctx.tx, provider, mappers, phase, base, identity)
            .await?;
        match provider.admin_roles {
            AdminRoleMapping::Allowed => Ok(mapped),
            AdminRoleMapping::Refused => {
                without_admin_roles(ctx.tx, ctx.realm.context(), mapped).await
            }
        }
    }

    pub(super) async fn mappers_of(
        &self,
        ctx: BrokerContext<'_>,
        provider: &IdentityProvider,
    ) -> BrokerResult<Vec<IdentityProviderMapper>> {
        Ok(ctx
            .tx
            .identity_provider_mappers()
            .list_for_provider(ctx.realm.context(), &provider.alias)
            .await?)
    }

    /// Applies the synchronizing mappers, and the identity's profile when the provider
    /// forces it.
    pub(super) async fn synchronize(
        &self,
        ctx: BrokerContext<'_>,
        provider: &IdentityProvider,
        mappers: &[IdentityProviderMapper],
        identity: &BrokeredIdentity,
        user: User,
    ) -> BrokerResult<User> {
        let base = match provider.sync_mode {
            SyncMode::Force => MappedUser::from_identity(identity, provider.trust_email),
            SyncMode::Import => MappedUser::from_user(&user),
        };
        let mapped = self
            .mapped(ctx, provider, mappers, MapperPhase::Update, base, identity)
            .await?;
        let updated = updated_user(user.clone(), &mapped);
        accounts::update(ctx.tx, ctx.realm, &provider.alias, user, updated, &mapped).await
    }
}
