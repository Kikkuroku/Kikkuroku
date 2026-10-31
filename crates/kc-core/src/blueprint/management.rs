use std::collections::BTreeSet;

use kc_model::vocabulary::management::{CLIENT_ID, role};
use kc_model::vocabulary::{admin_cli, scope};
use kc_model::{
    Client, ClientId, ClientIdentifier, GrantType, OidcSettings, RealmContext, RealmId, Role,
    RoleId, RoleName, ScopeBinding,
};

use super::scopes::built_in_scope;
use super::{Administration, derivation_name};
use crate::vocabulary::{id_namespace, separator};

const CLIENT_NAME: &str = "Realm management";
const CLIENT_DESCRIPTION: &str = "Holds the roles that grant access to the admin API";

const ROLES: &[(&str, &str)] = &[
    (
        role::VIEW_REALM,
        "Read realm settings, realm roles and client scopes",
    ),
    (
        role::MANAGE_REALM,
        "Change realm settings, realm roles and client scopes",
    ),
    (role::VIEW_CLIENTS, "Read clients and client roles"),
    (role::MANAGE_CLIENTS, "Change clients and client roles"),
    (role::VIEW_USERS, "Read users and groups"),
    (role::MANAGE_USERS, "Change users, groups and their roles"),
    (role::VIEW_EVENTS, "Read login and admin events"),
    (role::MANAGE_EVENTS, "Change event settings"),
    (
        role::VIEW_ORGANIZATIONS,
        "Read organizations, their members and groups",
    ),
    (
        role::MANAGE_ORGANIZATIONS,
        "Change organizations and their groups, remove members",
    ),
    (
        role::VIEW_IDENTITY_PROVIDERS,
        "Read identity providers and their mappers",
    ),
    (
        role::MANAGE_IDENTITY_PROVIDERS,
        "Change identity providers and their mappers",
    ),
    (role::IMPERSONATION, "Act as another user"),
    (
        role::QUERY_USERS,
        "Search users, limited to the users one may view",
    ),
    (
        role::QUERY_GROUPS,
        "Search groups, limited to the groups one may view",
    ),
    (
        role::QUERY_CLIENTS,
        "Search clients, limited to the clients one may view",
    ),
    (
        role::QUERY_REALMS,
        "List realms, limited to the realms one may view",
    ),
];
const REALM_ADMIN_DESCRIPTION: &str = "Every admin role of the realm";
const ADMIN_CLI_NAME: &str = "Admin CLI";
const ADMIN_CLI_DESCRIPTION: &str =
    "Public client administrators sign in with from a terminal through the device grant";

/// Id of the built-in client with the OAuth `client_id` `client_id`.
pub fn built_in_client(realm: RealmId, client_id: &str) -> ClientId {
    ClientId::derived(realm, &derivation_name(id_namespace::CLIENT, client_id))
}

/// Id of the role `name` of the built-in client `client_id`.
pub fn built_in_client_role(realm: RealmId, client_id: &str, name: &str) -> RoleId {
    let qualified = [client_id, separator::ID_NAMESPACE, name].concat();
    RoleId::derived(
        realm,
        &derivation_name(id_namespace::CLIENT_ROLE, &qualified),
    )
}

pub(super) struct Management {
    pub(super) client: Client,
    /// The composite `realm-admin` comes last.
    pub(super) roles: Vec<Role>,
}

/// Roles of admin realms, for the realms they administer.
const REALMS_ROLES: &[(&str, &str)] = &[
    (role::VIEW_REALMS, "Read the realms this realm administers"),
    (
        role::MANAGE_REALMS,
        "Create and delete the realms this realm administers",
    ),
];

/// Roles of the system tenant's admin realm, for the installation's tenants.
const TENANTS_ROLES: &[(&str, &str)] = &[
    (role::VIEW_TENANTS, "Read the installation's tenants"),
    (
        role::MANAGE_TENANTS,
        "Create, suspend and delete the installation's tenants",
    ),
];

impl Administration {
    /// The admin roles of a realm administering this much, besides `realm-admin`.
    fn roles(self) -> impl Iterator<Item = &'static (&'static str, &'static str)> {
        let (realms, tenants): (&[_], &[_]) = match self {
            Self::Realm => (&[], &[]),
            Self::Tenant => (REALMS_ROLES, &[]),
            Self::AllTenants => (REALMS_ROLES, TENANTS_ROLES),
        };
        ROLES.iter().chain(realms).chain(tenants)
    }
}

/// The `realm-management` client: a role container that cannot obtain tokens itself.
pub(super) fn management(realm: RealmContext, administration: Administration) -> Management {
    let client = Client {
        name: Some(CLIENT_NAME.to_owned()),
        description: Some(CLIENT_DESCRIPTION.to_owned()),
        ..Client::new(
            built_in_client(realm.realm_id(), CLIENT_ID),
            realm,
            ClientIdentifier::parse(CLIENT_ID).expect("the management client id is valid"),
        )
        .with_oidc(OidcSettings {
            grant_types: BTreeSet::new(),
            ..OidcSettings::default()
        })
    };
    let role = |name: &str, description: &str| {
        Role::client_role(
            built_in_client_role(realm.realm_id(), CLIENT_ID, name),
            realm,
            client.id,
            RoleName::parse(name).expect("built-in role names are valid"),
        )
        .with_description(description)
    };
    let leaves: Vec<Role> = administration
        .roles()
        .map(|(name, description)| role(name, description))
        .collect();
    let realm_admin = role(role::REALM_ADMIN, REALM_ADMIN_DESCRIPTION)
        .with_composites(leaves.iter().map(|leaf| leaf.id));
    Management {
        roles: leaves.into_iter().chain([realm_admin]).collect(),
        client,
    }
}

/// The `admin-cli` client: public, device grant only, so administrators sign in from a terminal
/// through their browser; its tokens are for the admin API and carry all their roles.
pub(super) fn admin_cli(realm: RealmContext) -> Client {
    let admin_api = built_in_scope(realm.realm_id(), scope::ADMIN_API);
    Client {
        name: Some(ADMIN_CLI_NAME.to_owned()),
        description: Some(ADMIN_CLI_DESCRIPTION.to_owned()),
        ..Client::new(
            built_in_client(realm.realm_id(), admin_cli::CLIENT_ID),
            realm,
            ClientIdentifier::parse(admin_cli::CLIENT_ID)
                .expect("the admin CLI client id is valid"),
        )
        .with_oidc(OidcSettings {
            grant_types: BTreeSet::from([GrantType::DeviceCode]),
            ..OidcSettings::default()
        })
        .with_scope(admin_api, ScopeBinding::Default)
        .with_full_scope()
    }
}
