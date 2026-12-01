use kc_model::{GroupId, RoleId, UserId};

use super::{may_hand_out, may_hand_out_groups, may_manage, only_realm_admins};
use crate::error::AdminError;
use crate::request::AdminRequest;

impl<P> AdminRequest<P> {
    /// [`may_hand_out`] for the request's actor in its realm.
    pub(crate) async fn may_hand_out(
        &self,
        roles: impl IntoIterator<Item = RoleId>,
    ) -> Result<(), AdminError> {
        may_hand_out(
            self.tx.as_ref(),
            self.context(),
            &self.actor,
            roles.into_iter().collect(),
            self.now,
        )
        .await
    }

    /// [`may_manage`] for the request's actor in its realm.
    pub(crate) async fn may_manage(&self, user: UserId) -> Result<(), AdminError> {
        may_manage(
            self.tx.as_ref(),
            self.context(),
            &self.actor,
            user,
            self.now,
        )
        .await
    }

    /// [`only_realm_admins`] for the request's actor in its realm.
    pub(crate) fn only_realm_admins(&self) -> Result<(), AdminError> {
        only_realm_admins(&self.actor, self.context())
    }

    /// [`may_hand_out_groups`] for the request's actor in its realm.
    pub(crate) async fn may_hand_out_groups(
        &self,
        groups: impl IntoIterator<Item = GroupId>,
    ) -> Result<(), AdminError> {
        may_hand_out_groups(
            self.tx.as_ref(),
            self.context(),
            &self.actor,
            groups.into_iter().collect(),
            self.now,
        )
        .await
    }
}
