mod accounts;
mod clients;
mod roles;
mod shared;
mod users;

use kc_core::user_profile::ValidatorRegistry;
use std::collections::BTreeSet;

use kc_broker::Presets;
use kc_crypto::HashVerifiers;
use kc_model::{
    Client, Credential, FederatedIdentity, Group, GroupId, OrganizationMember, RealmContext, Role,
    RoleId, Secret, Timestamp, User, UserConsent, UserId,
};

use super::authorization::PlannedAuthorization;
use super::names::Names;
use super::written::{Outcome, Written};
use crate::transfer::snapshot::{GroupPath, Snapshot};

pub(crate) use self::shared::{imported_target, representation};

/// What the planner builds from: the realm before the import, every name after it, and the
/// time of the import.
pub(super) struct Context<'a> {
    pub(super) snapshot: &'a Snapshot,
    pub(super) names: Names,
    pub(super) presets: &'a Presets,
    pub(super) validators: &'a ValidatorRegistry,
    /// What imported password hashes have to be checkable with.
    pub(super) verifiers: &'a HashVerifiers,
    /// Whether the realm has organizations on once the import is done.
    pub(super) organizations_enabled: bool,
    pub(super) now: Timestamp,
}

pub(super) enum PlannedPassword {
    Hashed(Credential),
    Plain(Secret),
}

pub(super) struct PlannedClient {
    pub(super) client: Written<Client>,
    pub(super) roles: Vec<Written<Role>>,
    pub(super) service_account: Option<PlannedServiceAccount>,
    pub(super) authorization: PlannedAuthorization,
}

impl PlannedClient {
    /// The client's outcome; changing only its service account's roles or its resource
    /// server updates it too.
    pub(super) fn outcome(&self) -> Outcome {
        let account_changes = self
            .service_account
            .as_ref()
            .is_some_and(PlannedServiceAccount::changes);
        match self.client.outcome() {
            Outcome::Unchanged if account_changes || self.authorization.changes() => {
                Outcome::Updated
            }
            outcome => outcome,
        }
    }
}

/// The service account of a client using the client credentials grant.
pub(super) enum PlannedServiceAccount {
    /// The client has none yet.
    New {
        user: Box<User>,
        roles: BTreeSet<RoleId>,
    },
    /// The client's account, with the roles it gains and loses.
    Held {
        user: UserId,
        grants: BTreeSet<RoleId>,
        revokes: BTreeSet<RoleId>,
    },
}

impl PlannedServiceAccount {
    fn changes(&self) -> bool {
        match self {
            Self::New { .. } => true,
            Self::Held {
                grants, revokes, ..
            } => !grants.is_empty() || !revokes.is_empty(),
        }
    }
}

pub(super) struct PlannedGroup {
    pub(super) group: Written<Group>,
    pub(super) path: GroupPath,
}

pub(super) struct PlannedUser {
    pub(super) user: User,
    pub(super) password: Option<PlannedPassword>,
    pub(super) roles: BTreeSet<RoleId>,
    pub(super) memberships: Vec<OrganizationMember>,
    /// Groups of the realm and of the user's organizations.
    pub(super) groups: BTreeSet<GroupId>,
    pub(super) links: Vec<FederatedIdentity>,
    pub(super) consents: Vec<UserConsent>,
}

impl Context<'_> {
    pub(super) fn realm(&self) -> RealmContext {
        self.snapshot.realm.context()
    }
}
