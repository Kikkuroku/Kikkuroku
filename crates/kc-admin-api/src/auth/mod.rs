mod authorizer;
pub(crate) mod bearer;
mod role;

use std::collections::BTreeSet;
use std::error::Error;
use std::fmt;
use std::net::IpAddr;

use async_trait::async_trait;
use std::collections::BTreeMap;

use kc_model::{ClientId, OrganizationAdmin, OrganizationId, RealmContext, TenantContext, UserId};

pub use self::authorizer::RoleAuthorizer;
pub use self::role::AdminRole;

/// What a group of endpoints administers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum AdminArea {
    /// Realm settings, realm roles and client scopes.
    Realm,
    /// Clients and their roles.
    Clients,
    /// Users, groups, memberships and role mappings.
    Users,
    /// Login and admin events.
    Events,
    /// Organizations, their members and their groups; organization admins hold it for their own
    /// organization only.
    Organizations,
    /// The realms of a tenant: creating, listing and deleting them.
    Realms,
    /// The installation's tenants; operators only.
    Tenants,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AdminAction {
    View(AdminArea),
    Manage(AdminArea),
}

/// Which realms an actor's admin roles apply to, given the realm that issued its token.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Reach {
    /// A token of the administered realm itself.
    Realm,
    /// A token of the tenant's admin realm: every realm of that tenant.
    Tenant,
    /// A token of the system tenant's admin realm (operators): every realm of every tenant.
    AllTenants,
}

/// An authenticated caller of the admin API.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdminActor {
    /// The realm that issued the caller's token.
    pub realm: RealmContext,
    pub reach: Reach,
    /// The token's user, or the client's service account.
    pub user_id: UserId,
    pub client_id: ClientId,
    /// Admin roles of the issuing realm the token's client may exercise.
    pub roles: BTreeSet<AdminRole>,
    /// Organizations of the issuing realm the actor administers as a member.
    pub organizations: BTreeMap<OrganizationId, OrganizationAdmin>,
    pub ip_address: Option<IpAddr>,
}

impl AdminActor {
    pub fn reaches(&self, target: &AdminTarget) -> bool {
        match self.reach {
            Reach::Realm => target.realm() == Some(self.realm),
            Reach::Tenant => target.tenant() == Some(self.realm.tenant()),
            Reach::AllTenants => true,
        }
    }

    /// The actor as recorded in admin events.
    /// Whether the actor administers the organization `target` names, as one of its members.
    pub fn administers(&self, target: &AdminTarget, action: AdminAction) -> bool {
        match target {
            AdminTarget::Organization {
                realm,
                organization,
            } if *realm == self.realm => self
                .organizations
                .get(organization)
                .is_some_and(|admin| role::delegated(*admin, action)),
            _ => false,
        }
    }

    pub fn event_actor(&self) -> kc_model::AdminActor {
        kc_model::AdminActor {
            realm_id: self.realm.realm_id(),
            client_id: Some(self.client_id),
            user_id: Some(self.user_id),
            ip_address: self.ip_address,
        }
    }
}

/// What an admin request operates on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AdminTarget {
    /// One realm and everything in it.
    Realm(RealmContext),
    /// A tenant as a whole: its realms.
    Tenant(TenantContext),
    /// One organization of a realm.
    Organization {
        realm: RealmContext,
        organization: OrganizationId,
    },
    /// Every tenant of the installation.
    Installation,
}

impl AdminTarget {
    /// The tenant the target lies in; `None` for the installation.
    pub const fn tenant(self) -> Option<TenantContext> {
        match self {
            Self::Realm(realm) | Self::Organization { realm, .. } => Some(realm.tenant()),
            Self::Tenant(tenant) => Some(tenant),
            Self::Installation => None,
        }
    }

    /// The realm the target lies in; `None` for a whole tenant or the installation.
    pub const fn realm(self) -> Option<RealmContext> {
        match self {
            Self::Realm(realm) | Self::Organization { realm, .. } => Some(realm),
            Self::Tenant(_) | Self::Installation => None,
        }
    }

    /// The organization `organization` of the realm this target addresses.
    pub const fn organization(self, organization: OrganizationId) -> Option<Self> {
        match self {
            Self::Realm(realm) => Some(Self::Organization {
                realm,
                organization,
            }),
            Self::Tenant(_) | Self::Organization { .. } | Self::Installation => None,
        }
    }
}

/// The actor may not perform the action on the target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Denied {
    action: AdminAction,
}

impl Denied {
    pub const fn new(action: AdminAction) -> Self {
        Self { action }
    }

    pub const fn action(&self) -> AdminAction {
        self.action
    }
}

impl fmt::Display for Denied {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?} denied", self.action)
    }
}

impl Error for Denied {}

/// Decides whether an authenticated actor may perform an action; the extension point for
/// finer-grained admin permissions.
#[async_trait]
pub trait AdminAuthorizer: Send + Sync + fmt::Debug {
    async fn authorize(
        &self,
        actor: &AdminActor,
        action: AdminAction,
        target: &AdminTarget,
    ) -> Result<(), Denied>;
}
