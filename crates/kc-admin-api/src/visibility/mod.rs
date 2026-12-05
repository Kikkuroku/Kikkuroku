//! Which users an admin's listings show: everyone to those whose roles let them view users,
//! otherwise the users fine-grained permissions let them view and whose roles they supervise.

mod reading;

use std::collections::BTreeSet;

use kc_authz::{AccessRequest, AdminPermissions, Applicable, Decision, Identity};
use kc_core::{AuthorizationFacts, StoredFacts};
use kc_model::authz::UserAccess;
use kc_model::{GroupId, RoleId, UserId};

use crate::auth::{AdminAction, AdminArea, AdminTarget, RoleAuthorizer};
use crate::error::AdminError;
use crate::request::AdminRequest;
use crate::supervision::Supervised;

pub(crate) use self::reading::{count, scan};

/// Which users a listing shows its admin.
pub(crate) enum Visibility {
    Everyone,
    Permitted(Box<Permitted>),
}

/// Users the admin's permissions let them view and whose roles they all supervise.
pub(crate) struct Permitted {
    permissions: AdminPermissions,
    identity: Identity,
    supervised: Supervised,
}

impl Permitted {
    /// What decides which users to show, the applicable permissions evaluated once.
    pub(crate) fn admission(&self) -> Admission<'_> {
        Admission {
            applicable: self.permissions.applying_to(&self.identity),
            supervised: &self.supervised,
        }
    }
}

/// Decides which candidates a filtered listing shows.
pub(crate) struct Admission<'a> {
    applicable: Applicable<'a>,
    supervised: &'a Supervised,
}

impl Admission<'_> {
    fn admits(
        &self,
        user: UserId,
        lineage: Vec<BTreeSet<GroupId>>,
        held: &BTreeSet<RoleId>,
    ) -> bool {
        let request = AccessRequest::User {
            user,
            lineage,
            access: UserAccess::View,
        };
        self.applicable.decide(&request) == Some(Decision::Permit) && self.supervised.covers(held)
    }
}

impl Visibility {
    pub(crate) async fn of<P: Sync>(request: &AdminRequest<P>) -> Result<Self, AdminError> {
        let realm = request.context();
        let viewer = AdminAction::View(AdminArea::Users);
        if RoleAuthorizer::decide(&request.actor, viewer, &AdminTarget::Realm(realm)).is_ok() {
            return Ok(Self::Everyone);
        }
        let identity = Identity::new(request.now);
        if request.actor.realm != realm {
            return Ok(Self::Permitted(Box::new(Permitted {
                permissions: AdminPermissions::default(),
                identity,
                supervised: Supervised::default(),
            })));
        }
        let facts = StoredFacts(request.tx.as_ref());
        let (policies, permissions) = facts.admin_permissions(realm).await?;
        let permissions = AdminPermissions::compile(&policies, permissions).unwrap_or_else(|_| {
            tracing::warn!(realm = %realm.realm_id(), "admin permissions do not compile");
            AdminPermissions::default()
        });
        let identity = facts
            .identity(
                realm,
                request.actor.user_id,
                Some(request.actor.client_id),
                request.now,
            )
            .await?;
        let supervised = Supervised::of(&facts, &request.actor, realm).await?;
        Ok(Self::Permitted(Box::new(Permitted {
            permissions,
            identity,
            supervised,
        })))
    }
}
