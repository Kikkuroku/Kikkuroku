//! Role supervision: admins acting through fine-grained permissions rather than their roles act
//! only on users whose roles they all supervise, and hand out only roles they supervise.

use std::collections::BTreeSet;

use kc_core::{AuthorizationFacts, StoredFacts, conferred_roles};
use kc_model::{GroupId, RealmContext, RoleId, UserId};

use crate::auth::AdminActor;
use crate::error::AdminError;
use crate::request::{AdminRequest, Authority};
use crate::violation::Refusal;

/// The roles an admin supervises in a realm.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Supervised(BTreeSet<RoleId>);

impl Supervised {
    /// The roles `actor` supervises in `realm`; none in realms other than its own.
    pub(crate) async fn of(
        facts: &dyn AuthorizationFacts,
        actor: &AdminActor,
        realm: RealmContext,
    ) -> Result<Self, AdminError> {
        if actor.realm != realm {
            return Ok(Self::default());
        }
        Ok(Self(facts.supervised(realm, actor.user_id).await?))
    }

    pub(crate) fn covers(&self, roles: &BTreeSet<RoleId>) -> bool {
        roles.is_subset(&self.0)
    }
}

/// Fails with 403 unless `actor` supervises every role `user` holds.
pub(crate) async fn may_act_on(
    facts: &dyn AuthorizationFacts,
    actor: &AdminActor,
    realm: RealmContext,
    user: UserId,
) -> Result<(), AdminError> {
    let supervised = Supervised::of(facts, actor, realm).await?;
    let held = facts.held_roles(realm, user).await?;
    if supervised.covers(&held) {
        Ok(())
    } else {
        Err(AdminError::forbidden(&Refusal::Unsupervised))
    }
}

impl<P> AdminRequest<P> {
    /// Fails with 403 unless the request may grant `roles` or revoke them, directly or through
    /// groups: roles authorized it, or the actor supervises all of them.
    pub(crate) async fn may_supervise(
        &self,
        roles: impl IntoIterator<Item = RoleId>,
    ) -> Result<(), AdminError> {
        if self.authority == Authority::Roles {
            return Ok(());
        }
        let roles: BTreeSet<RoleId> = roles.into_iter().collect();
        let facts = StoredFacts(self.tx.as_ref());
        if Supervised::of(&facts, &self.actor, self.context())
            .await?
            .covers(&roles)
        {
            Ok(())
        } else {
            Err(AdminError::forbidden(&Refusal::RoleNotSupervised))
        }
    }

    /// [`Self::may_supervise`] for the roles members get from `groups`: their mappings and
    /// those of their ancestors.
    pub(crate) async fn may_supervise_groups(
        &self,
        groups: impl IntoIterator<Item = GroupId>,
    ) -> Result<(), AdminError> {
        if self.authority == Authority::Roles {
            return Ok(());
        }
        let conferred = conferred_roles(
            self.tx.as_ref(),
            self.context(),
            groups.into_iter().collect(),
        )
        .await?;
        self.may_supervise(conferred).await
    }
}
