use std::future;
use std::pin::pin;

use async_trait::async_trait;
use futures::{StreamExt, TryStreamExt, stream};
use kc_core::effective_roles;
use kc_model::vocabulary::authenticator::config;
use kc_model::vocabulary::separator;
use kc_model::{ClientIdentifier, Role, RoleContainer, RoleName, StringMap, ValidationError};

use crate::config::{ConfigEntries, ConfigError, StepConfig, check_config};
use crate::error::AuthResult;
use crate::provider::{Condition, StepContext};

/// Matches when the user has the role - directly, through a group, a composite or the realm's
/// default role - or, with `negate`, when they do not. A role that does not exist is a role
/// nobody has.
#[derive(Debug, Clone, Copy, Default)]
pub struct UserRole;

/// A role as configured: `name` for a realm role, `client.name` for a role of the client with
/// that client id.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RoleReference {
    /// The client roles the reference can stand for, split at each separator from the left;
    /// the first whose client exists is meant.
    client_roles: Vec<(ClientIdentifier, RoleName)>,
    realm_role: RoleName,
}

impl RoleReference {
    pub(crate) fn parse(raw: &str) -> Result<Self, ValidationError> {
        let realm_role = RoleName::parse(raw)?;
        let whole = realm_role.as_str();
        let client_roles = whole
            .match_indices(separator::CLIENT_ROLE)
            .filter_map(|(at, separator)| {
                let client = ClientIdentifier::parse(whole.get(..at)?).ok()?;
                let role =
                    RoleName::parse(whole.get(at.saturating_add(separator.len())..)?).ok()?;
                Some((client, role))
            })
            .collect();
        Ok(Self {
            client_roles,
            realm_role,
        })
    }

    async fn resolve(&self, ctx: &StepContext<'_>) -> AuthResult<Option<Role>> {
        let realm = ctx.realm.context();
        let clients = stream::iter(&self.client_roles)
            .then(|(client_id, role)| async move {
                ctx.tx
                    .clients()
                    .get_by_client_id(realm, client_id)
                    .await
                    .map(|client| client.map(|client| (RoleContainer::Client(client.id), role)))
            })
            .try_filter_map(|found| future::ready(Ok(found)));
        let (container, name) = pin!(clients)
            .try_next()
            .await?
            .unwrap_or((RoleContainer::Realm, &self.realm_role));
        Ok(ctx.tx.roles().get_by_name(realm, container, name).await?)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct UserRoleConfig {
    role: RoleReference,
    negate: bool,
}

impl StepConfig for UserRoleConfig {
    fn parse(config: Option<&StringMap>) -> Result<Self, ConfigError> {
        let entries = ConfigEntries::of(config);
        Ok(Self {
            role: entries.required_parsed(config::ROLE, RoleReference::parse)?,
            negate: entries.flag(config::NEGATE, false)?,
        })
    }
}

#[async_trait]
impl Condition for UserRole {
    fn check_config(&self, config: Option<&StringMap>) -> Result<(), ConfigError> {
        check_config::<UserRoleConfig>(config)
    }

    async fn matches(&self, ctx: &StepContext<'_>) -> AuthResult<bool> {
        let config = UserRoleConfig::parse(ctx.config)?;
        let Some(user) = ctx.user else {
            return Ok(false);
        };
        let has = match config.role.resolve(ctx).await? {
            Some(role) => effective_roles(ctx.tx, ctx.realm.context(), user.id)
                .await?
                .contains(&role.id),
            None => false,
        };
        Ok(has != config.negate)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn client_role(client: &str, role: &str) -> (ClientIdentifier, RoleName) {
        (
            ClientIdentifier::parse(client).unwrap(),
            RoleName::parse(role).unwrap(),
        )
    }

    #[test]
    fn references_stand_for_every_client_split_and_the_realm_role() {
        let reference = RoleReference::parse(" my.app.admin ").unwrap();
        assert_eq!(
            reference.client_roles,
            [
                client_role("my", "app.admin"),
                client_role("my.app", "admin")
            ]
        );
        assert_eq!(reference.realm_role, "my.app.admin");
        for realm_role in ["admin", ".admin."] {
            assert_eq!(RoleReference::parse(realm_role).unwrap().client_roles, []);
        }
        assert!(RoleReference::parse(" ").is_err());
    }
}
