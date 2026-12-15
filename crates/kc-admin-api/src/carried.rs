//! Guards on what tokens are made to carry beyond what their users hold through the realm's
//! role mappings: the roles and audiences protocol mappers add, and the roles of a client's or
//! a client scope's role scope. Making tokens carry a role asks what handing the role out asks
//! (see [`crate::escalation`]), and realm admins for the roles of the `account` client: every
//! user holds them, and a client carrying them acts on the account of whoever signs in to it.

use std::collections::{BTreeMap, BTreeSet};

use kc_core::expand_roles;
use kc_model::vocabulary::account;
use kc_model::{
    Audience, AudienceClaim, ClientId, ClientIdentifier, ClientScopeId, HardcodedRole, Mapping,
    RoleContainer, RoleId, ScopeBinding,
};

use crate::auth::{AdminAction, AdminArea, AdminRole, AdminTarget};
use crate::error::AdminError;
use crate::escalation::{administers, check};
use crate::request::AdminRequest;
use crate::violation::Refusal;

impl<P> AdminRequest<P> {
    /// Fails with 403 unless the actor may make tokens carry `roles`: it may hand them out, and
    /// administers the realm when one of them is, or contains, a role of the `account` client.
    pub(crate) async fn may_carry(
        &self,
        roles: impl IntoIterator<Item = RoleId>,
    ) -> Result<(), AdminError> {
        let roles: BTreeSet<RoleId> = roles.into_iter().collect();
        self.may_hand_out(roles.iter().copied()).await?;
        if self.manage_accounts(roles).await? {
            self.only_realm_admins()
        } else {
            Ok(())
        }
    }

    /// Fails with 403 unless the actor administers the realm, when a client bound to the scopes
    /// `before` is bound to `after` and gains a scope whose role scope holds, or contains, a
    /// role of the `account` client.
    pub(crate) async fn may_bind_roles(
        &self,
        before: &BTreeMap<ClientScopeId, ScopeBinding>,
        after: &BTreeMap<ClientScopeId, ScopeBinding>,
    ) -> Result<(), AdminError> {
        if after.keys().all(|scope| before.contains_key(scope)) {
            return Ok(());
        }
        let gained: BTreeSet<RoleId> = self
            .tx
            .client_scopes()
            .list(self.context())
            .await?
            .into_iter()
            .filter(|scope| after.contains_key(&scope.id) && !before.contains_key(&scope.id))
            .flat_map(|scope| scope.scope_mappings)
            .collect();
        if self.manage_accounts(gained).await? {
            self.only_realm_admins()
        } else {
            Ok(())
        }
    }

    /// Whether one of `roles` is, or contains, a role of the realm's `account` client.
    async fn manage_accounts(&self, roles: BTreeSet<RoleId>) -> Result<bool, AdminError> {
        let realm = self.context();
        let Some(account) = self
            .tx
            .clients()
            .get_by_client_id(realm, &ClientIdentifier::from_builtin(account::CLIENT_ID))
            .await?
        else {
            return Ok(false);
        };
        let carried = expand_roles(self.tx.as_ref(), realm, roles).await?;
        Ok(self
            .tx
            .roles()
            .get_many(realm, &carried)
            .await?
            .iter()
            .any(|role| role.container == RoleContainer::Client(account.id)))
    }

    /// Fails with 403 unless the actor may store `mapping` for `owner`, the client whose tokens
    /// it changes (`None` for a client scope): a hardcoded role as [`Self::may_carry`], and an
    /// audience naming another client, by id or by its client id, only for who manages the
    /// realm's clients and may manage that one.
    pub(crate) async fn may_map(
        &self,
        owner: Option<ClientId>,
        mapping: &Mapping,
    ) -> Result<(), AdminError> {
        match mapping {
            Mapping::HardcodedRole(HardcodedRole { role }) => self.may_carry([*role]).await,
            Mapping::Audience(AudienceClaim { audience }) => {
                match self.addressed(audience).await? {
                    Some(client) if Some(client) != owner => self.may_address(client).await,
                    Some(_) | None => Ok(()),
                }
            }
            _ => Ok(()),
        }
    }

    /// The client of the realm `audience` names, if it names one.
    async fn addressed(&self, audience: &Audience) -> Result<Option<ClientId>, AdminError> {
        match audience {
            Audience::Client(client) => Ok(Some(*client)),
            Audience::Custom(name) => match ClientIdentifier::parse(name) {
                Ok(client_id) => Ok(self
                    .tx
                    .clients()
                    .get_by_client_id(self.context(), &client_id)
                    .await?
                    .map(|client| client.id)),
                Err(_) => Ok(None),
            },
        }
    }

    /// Fails with 403 unless the actor manages the clients of the realm, not single ones
    /// through fine-grained permissions, and passes the guards of managing `client`.
    async fn may_address(&self, client: ClientId) -> Result<(), AdminError> {
        let realm = self.context();
        let manages = AdminRole::Manage(AdminArea::Clients);
        let everywhere = administers(&self.actor, realm)
            || (self.actor.roles.contains(&manages)
                && self.actor.reaches(&AdminTarget::Realm(realm)));
        if !everywhere {
            return Err(AdminError::forbidden(&Refusal::AdminRoleNotHeld));
        }
        check(
            self.tx.as_ref(),
            &self.actor,
            &[AdminAction::Manage(AdminArea::Clients)],
            &AdminTarget::Client { realm, client },
            self.now,
        )
        .await
    }
}
