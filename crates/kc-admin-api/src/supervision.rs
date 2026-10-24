//! Role supervision: admins acting through fine-grained permissions rather than their roles act
//! only on users whose roles they all supervise, and hand out only roles they supervise.

use std::collections::BTreeSet;

use kc_core::{AuthorizationFacts, StoredFacts};
use kc_model::{RealmContext, RoleId, UserId};

use crate::auth::{AdminAction, AdminActor, AdminTarget, RoleAuthorizer};
use crate::error::AdminError;
use crate::request::AdminRequest;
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

/// Fails with 403 unless `actor` may grant `roles` to users or revoke them: its roles let it map
/// roles throughout `realm`, or it supervises all of them.
pub(crate) async fn may_hand_out(
    facts: &dyn AuthorizationFacts,
    actor: &AdminActor,
    realm: RealmContext,
    roles: &BTreeSet<RoleId>,
) -> Result<(), AdminError> {
    if RoleAuthorizer::decide(actor, AdminAction::MapRoles, &AdminTarget::Realm(realm)).is_ok() {
        return Ok(());
    }
    if Supervised::of(facts, actor, realm).await?.covers(roles) {
        Ok(())
    } else {
        Err(AdminError::forbidden(&Refusal::RoleNotSupervised))
    }
}

impl<P> AdminRequest<P> {
    /// [`may_hand_out`] for the request's actor in its realm.
    pub(crate) async fn may_supervise(
        &self,
        roles: impl IntoIterator<Item = RoleId>,
    ) -> Result<(), AdminError> {
        may_hand_out(
            &StoredFacts(self.tx.as_ref()),
            &self.actor,
            self.context(),
            &roles.into_iter().collect(),
        )
        .await
    }
}
