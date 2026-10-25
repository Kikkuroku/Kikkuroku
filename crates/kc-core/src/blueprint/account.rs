use std::collections::BTreeSet;

use kc_model::vocabulary::account::{CLIENT_ID, role};
use kc_model::{Client, ClientIdentifier, OidcSettings, RealmContext, Role, RoleId, RoleName};

use super::management::{built_in_client, built_in_client_role};

const CLIENT_NAME: &str = "Account";
const CLIENT_DESCRIPTION: &str =
    "Holds the roles that let users manage their own account through the account API";

/// The roles, what they allow, and whether every user gets them.
const ROLES: [(&str, &str, bool); 3] = [
    (
        role::VIEW_PROFILE,
        "Read one's own profile, credentials, sessions and applications",
        true,
    ),
    (
        role::MANAGE_ACCOUNT,
        "Change one's own profile, credentials, sessions and applications",
        true,
    ),
    (role::DELETE_ACCOUNT, "Delete one's own account", false),
];

pub(super) struct Account {
    pub(super) client: Client,
    pub(super) roles: Vec<Role>,
    /// The roles every user of the realm gets.
    pub(super) defaults: Vec<RoleId>,
}

/// The `account` client: a role container that cannot obtain tokens itself and the audience of
/// the account API, which users' tokens get through their `account` roles.
pub(super) fn account(realm: RealmContext) -> Account {
    let client = Client {
        name: Some(CLIENT_NAME.to_owned()),
        description: Some(CLIENT_DESCRIPTION.to_owned()),
        ..Client::new(
            built_in_client(realm.realm_id(), CLIENT_ID),
            realm,
            ClientIdentifier::parse(CLIENT_ID).expect("the account client id is valid"),
        )
        .with_oidc(OidcSettings {
            grant_types: BTreeSet::new(),
            ..OidcSettings::default()
        })
    };
    let roles: Vec<(Role, bool)> = ROLES
        .iter()
        .map(|(name, description, default)| {
            let role = Role::client_role(
                built_in_client_role(realm.realm_id(), CLIENT_ID, name),
                realm,
                client.id,
                RoleName::parse(name).expect("built-in role names are valid"),
            )
            .with_description(*description);
            (role, *default)
        })
        .collect();
    Account {
        defaults: roles
            .iter()
            .filter(|(_, default)| *default)
            .map(|(role, _)| role.id)
            .collect(),
        roles: roles.into_iter().map(|(role, _)| role).collect(),
        client,
    }
}
