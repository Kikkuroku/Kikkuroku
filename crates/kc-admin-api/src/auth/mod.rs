mod authorizer;
pub(crate) mod bearer;
mod role;
pub(crate) mod step_up;

use std::collections::BTreeSet;
use std::error::Error;
use std::fmt;
use std::net::IpAddr;

use async_trait::async_trait;
use std::collections::BTreeMap;

use kc_core::AuthorizationFacts;
use kc_model::realm::StepUpPolicy;
use kc_model::{
    ActorHome, ClientId, GroupId, OrganizationAdmin, OrganizationId, RealmContext, TenantContext,
    Timestamp, UserId, UserSessionId, Username,
};

pub use self::authorizer::{PermissionAuthorizer, RoleAuthorizer};
pub use self::role::AdminRole;
use crate::error::AdminError;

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
    /// Identity providers and their mappers.
    IdentityProviders,
    /// The realms of a tenant: creating, listing and deleting them.
    Realms,
    /// The installation's tenants; operators only.
    Tenants,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AdminAction {
    /// What only realm admins do: changing what decides who administers what.
    Administer,
    /// Searching the area; listings show what the actor may view.
    Query(AdminArea),
    /// Listing groups; listings show those the actor may view. Part of viewing users.
    QueryGroups,
    View(AdminArea),
    Manage(AdminArea),
    /// Granting users and groups roles and revoking them; part of managing users.
    MapRoles,
    /// Adding users to groups and removing them; part of managing users.
    ManageMembership,
    /// Signing in as a user.
    Impersonate,
}

impl AdminAction {
    /// Whether the action changes something, as opposed to reading.
    pub const fn changes(self) -> bool {
        match self {
            Self::Query(_) | Self::QueryGroups | Self::View(_) => false,
            Self::Administer
            | Self::Manage(_)
            | Self::MapRoles
            | Self::ManageMembership
            | Self::Impersonate => true,
        }
    }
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
    /// The step-up the issuing realm asks before changes and the token's session lacks;
    /// changes answer with its challenge while set.
    pub pending_step_up: Option<StepUpPolicy>,
    /// When the user last authenticated in the token's session; `None` without a session.
    pub authenticated_at: Option<Timestamp>,
    /// The token's session; `None` for service accounts.
    pub session: Option<ActorSession>,
}

/// The session a caller signed in with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActorSession {
    pub id: UserSessionId,
    pub expires_at: Timestamp,
    pub username: Username,
    pub home: ActorHome,
    /// Someone else acts in it.
    pub impersonated: bool,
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
    /// One user of a realm.
    User { realm: RealmContext, user: UserId },
    /// One group of a realm.
    Group { realm: RealmContext, group: GroupId },
    /// One client of a realm.
    Client {
        realm: RealmContext,
        client: ClientId,
    },
    /// Every tenant of the installation.
    Installation,
}

impl AdminTarget {
    /// The tenant the target lies in; `None` for the installation.
    pub const fn tenant(self) -> Option<TenantContext> {
        match self {
            Self::Realm(realm)
            | Self::Organization { realm, .. }
            | Self::User { realm, .. }
            | Self::Group { realm, .. }
            | Self::Client { realm, .. } => Some(realm.tenant()),
            Self::Tenant(tenant) => Some(tenant),
            Self::Installation => None,
        }
    }

    /// The realm the target lies in; `None` for a whole tenant or the installation.
    pub const fn realm(self) -> Option<RealmContext> {
        match self {
            Self::Realm(realm)
            | Self::Organization { realm, .. }
            | Self::User { realm, .. }
            | Self::Group { realm, .. }
            | Self::Client { realm, .. } => Some(realm),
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
            _ => None,
        }
    }

    /// The user `user` of the realm this target addresses.
    pub const fn user(self, user: UserId) -> Option<Self> {
        match self {
            Self::Realm(realm) => Some(Self::User { realm, user }),
            _ => None,
        }
    }

    /// The group `group` of the realm this target addresses.
    pub const fn group(self, group: GroupId) -> Option<Self> {
        match self {
            Self::Realm(realm) => Some(Self::Group { realm, group }),
            _ => None,
        }
    }

    /// The client `client` of the realm this target addresses.
    pub const fn client(self, client: ClientId) -> Option<Self> {
        match self {
            Self::Realm(realm) => Some(Self::Client { realm, client }),
            _ => None,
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

/// What an authorizer may consult besides the actor: the facts of the addressed tenant and the
/// time of the request.
#[derive(Clone, Copy)]
pub struct AuthorizationContext<'a> {
    pub facts: &'a dyn AuthorizationFacts,
    pub at: Timestamp,
}

impl fmt::Debug for AuthorizationContext<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthorizationContext")
            .field("at", &self.at)
            .finish_non_exhaustive()
    }
}

/// Decides whether an authenticated actor may perform an action: fails with `Denied` (403), or
/// with the error that kept it from deciding.
#[async_trait]
pub trait AdminAuthorizer: Send + Sync + fmt::Debug {
    async fn authorize(
        &self,
        actor: &AdminActor,
        action: AdminAction,
        target: &AdminTarget,
        context: AuthorizationContext<'_>,
    ) -> Result<(), AdminError>;
}
