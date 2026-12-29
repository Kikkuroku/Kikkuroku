//! Which users and groups an admin's listings show: all of them to those whose roles let them
//! view users, otherwise the users fine-grained permissions let them view and whose roles they
//! supervise, and the groups they let them view.

mod groups;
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

pub(crate) use self::groups::{ShownGroup, shown_groups};
pub(crate) use self::reading::{count, scan};

/// The fine-grained permissions of the addressed realm and whom they are decided for.
struct Granted {
    permissions: AdminPermissions,
    identity: Identity,
}

impl Granted {
    /// `None` when the actor's roles let it view every user and group of the realm.
    async fn of<P: Sync>(request: &AdminRequest<P>) -> Result<Option<Self>, AdminError> {
        let realm = request.context();
        let viewer = AdminAction::View(AdminArea::Users);
        if RoleAuthorizer::decide(&request.actor, viewer, &AdminTarget::Realm(realm)).is_ok() {
            return Ok(None);
        }
        if request.actor.realm != realm {
            return Ok(Some(Self {
                permissions: AdminPermissions::default(),
                identity: Identity::new(request.now),
            }));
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
        Ok(Some(Self {
            permissions,
            identity,
        }))
    }

    /// The permissions that apply to the actor, evaluated once.
    fn applicable(&self) -> Applicable<'_> {
        self.permissions.applying_to(&self.identity)
    }
}

/// Which users a listing shows its admin.
pub(crate) enum Visibility {
    Everyone,
    Permitted(Box<Permitted>),
}

/// Users the admin's permissions let them view and whose roles they all supervise.
pub(crate) struct Permitted {
    granted: Granted,
    supervised: Supervised,
}

impl Permitted {
    /// What decides which users to show, the applicable permissions evaluated once.
    pub(crate) fn admission(&self) -> Admission<'_> {
        Admission {
            applicable: self.granted.applicable(),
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
        let Some(granted) = Granted::of(request).await? else {
            return Ok(Self::Everyone);
        };
        let realm = request.context();
        let supervised = if request.actor.realm == realm {
            Supervised::of(&StoredFacts(request.tx.as_ref()), &request.actor, realm).await?
        } else {
            Supervised::default()
        };
        Ok(Self::Permitted(Box::new(Permitted {
            granted,
            supervised,
        })))
    }
}
