mod account;
mod actions;
mod admin_ui;
mod flows;
mod management;
mod mappers;
mod scopes;

use std::collections::BTreeMap;

use kc_model::realm::{FlowBindings, RealmDefaults};
use kc_model::vocabulary::role::OFFLINE_ACCESS;
use kc_model::{
    AuthenticationFlow, Client, ClientScope, Realm, RealmId, RequiredAction, Role, RoleId, RoleName,
};

pub use self::admin_ui::{AdminUi, is_admin_ui};
pub use self::flows::first_broker_login_flow;
pub use self::management::{built_in_client, built_in_client_role};
pub use self::scopes::built_in_scope;
use crate::vocabulary::{id_namespace, separator};

/// Id of the built-in realm role `name` (`offline_access`, `default-roles-<realm>`).
pub fn built_in_role(realm: RealmId, name: &str) -> RoleId {
    RoleId::derived(realm, &derivation_name(id_namespace::ROLE, name))
}

/// The name the id of the built-in entity `name` in `namespace` is derived from.
fn derivation_name(namespace: &str, name: &str) -> String {
    [namespace, separator::ID_NAMESPACE, name].concat()
}

/// What a realm's admins administer: the realm itself, every realm of its tenant (the tenant's
/// admin realm), or every tenant (the system tenant's admin realm).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Administration {
    #[default]
    Realm,
    Tenant,
    AllTenants,
}

/// Everything a new realm starts with. Pure: ids of built-in entities are derived from the
/// realm id, so the same realm always yields the same blueprint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RealmBlueprint {
    /// The realm wired to the built-in entities below.
    pub realm: Realm,
    /// Created before the roles, which may belong to them.
    pub clients: Vec<Client>,
    /// Ordered so that composites come after the roles they contain.
    pub roles: Vec<Role>,
    pub client_scopes: Vec<ClientScope>,
    pub flows: Vec<AuthenticationFlow>,
    pub required_actions: Vec<RequiredAction>,
}

impl RealmBlueprint {
    /// A realm administering itself.
    #[must_use]
    pub fn new(realm: Realm) -> Self {
        Self::administering(realm, Administration::Realm)
    }

    /// A realm whose admin roles reach as far as `administration`.
    #[must_use]
    pub fn administering(realm: Realm, administration: Administration) -> Self {
        let context = realm.context();
        let role = |name: RoleName| {
            Role::realm_role(built_in_role(realm.id, name.as_str()), context, name)
        };
        let offline_access =
            role(RoleName::from_builtin(OFFLINE_ACCESS)).with_description("Offline tokens");
        let default_roles = role(RoleName::default_roles_of(&realm.name))
            .with_description("Roles every user of the realm gets");
        let account = account::account(context);
        let default_roles = default_roles.with_composites(
            [offline_access.id]
                .into_iter()
                .chain(account.defaults.iter().copied()),
        );
        let scopes = scopes::built_in_scopes(context, offline_access.id);
        let flows = flows::built_in_flows(context);
        let management = management::management(context, administration);
        let realm = Realm {
            flows: flows.bindings,
            defaults: RealmDefaults {
                role_id: Some(default_roles.id),
                client_scopes: scopes
                    .iter()
                    .filter_map(|s| s.binding.map(|binding| (s.scope.id, binding)))
                    .collect(),
                ..realm.defaults
            },
            ..realm
        };
        let admin_ui = match administration {
            Administration::Realm => None,
            Administration::Tenant | Administration::AllTenants => {
                Some(AdminUi::default().client(context))
            }
        };
        Self {
            required_actions: actions::built_in_actions(context),
            clients: [
                management.client,
                management::admin_cli(context),
                account.client,
            ]
            .into_iter()
            .chain(admin_ui)
            .collect(),
            roles: [offline_access]
                .into_iter()
                .chain(account.roles)
                .chain([default_roles])
                .chain(management.roles)
                .collect(),
            client_scopes: scopes.into_iter().map(|s| s.scope).collect(),
            flows: flows.flows,
            realm,
        }
    }

    /// The blueprint with `ui`'s URIs on the `admin-ui` client of admin realms.
    #[must_use]
    pub fn with_admin_ui(self, ui: &AdminUi) -> Self {
        Self {
            clients: self
                .clients
                .into_iter()
                .map(|client| ui.configure(client))
                .collect(),
            ..self
        }
    }

    /// The clients without their client scopes, as they are created before the scopes (whose
    /// role mappings need the clients' roles).
    #[must_use]
    pub fn unwired_clients(&self) -> Vec<Client> {
        self.clients
            .iter()
            .map(|client| Client {
                client_scopes: BTreeMap::new(),
                ..client.clone()
            })
            .collect()
    }

    /// The realm without references to the built-in entities, as it must be created before them.
    #[must_use]
    pub fn unwired_realm(&self) -> Realm {
        Realm {
            flows: FlowBindings::default(),
            defaults: RealmDefaults::default(),
            ..self.realm.clone()
        }
    }
}

#[cfg(test)]
mod tests {
    use kc_model::vocabulary::role::DEFAULT_ROLES_PREFIX;

    use std::collections::BTreeSet;

    use kc_model::vocabulary::account::{CLIENT_ID as ACCOUNT_CLIENT_ID, role as account_role};
    use kc_model::vocabulary::management::{self, role as admin_role};
    use kc_model::vocabulary::{admin_cli, scope};
    use kc_model::{ClientAuthentication, GrantType};
    use kc_model::{RealmId, RoleContainer, ScopeBinding, TenantContext, TenantId};

    use super::*;

    fn blueprint() -> RealmBlueprint {
        let realm = Realm::new(
            RealmId::generate(),
            TenantContext::new(TenantId::generate()),
            "Acme".parse().unwrap(),
        );
        RealmBlueprint::new(realm)
    }

    #[test]
    fn blueprint_is_deterministic() {
        let blueprint = blueprint();
        assert_eq!(RealmBlueprint::new(blueprint.unwired_realm()), blueprint);
    }

    #[test]
    fn blueprint_is_self_consistent() {
        let blueprint = blueprint();
        let role_ids: BTreeSet<_> = blueprint.roles.iter().map(|r| r.id).collect();
        let scope_ids: BTreeSet<_> = blueprint.client_scopes.iter().map(|s| s.id).collect();
        let flow_ids: BTreeSet<_> = blueprint.flows.iter().map(|f| f.id).collect();
        let defaults = &blueprint.realm.defaults;

        assert!(defaults.role_id.is_some_and(|id| role_ids.contains(&id)));
        assert!(
            defaults
                .client_scopes
                .keys()
                .all(|id| scope_ids.contains(id))
        );
        assert!(
            blueprint
                .realm
                .flows
                .iter()
                .all(|id| flow_ids.contains(&id))
        );
        assert!(
            blueprint
                .roles
                .iter()
                .flat_map(|r| &r.composites)
                .all(|id| role_ids.contains(id))
        );
        assert!(
            blueprint
                .client_scopes
                .iter()
                .flat_map(|s| &s.scope_mappings)
                .all(|id| role_ids.contains(id))
        );
        let client_ids: BTreeSet<_> = blueprint.clients.iter().map(|c| c.id).collect();
        assert!(blueprint.roles.iter().all(|r| match r.container {
            RoleContainer::Realm => true,
            RoleContainer::Client(client) => client_ids.contains(&client),
        }));
        assert!(
            blueprint
                .roles
                .iter()
                .enumerate()
                .all(
                    |(position, r)| r.composites.iter().all(|id| blueprint.roles[..position]
                        .iter()
                        .any(|earlier| earlier.id == *id))
                )
        );
        assert!(blueprint.clients.iter().all(|c| c.validate().is_ok()));
        let step_ids: Vec<_> = blueprint
            .flows
            .iter()
            .flat_map(AuthenticationFlow::walk)
            .map(|s| s.id)
            .collect();
        assert_eq!(
            step_ids.iter().collect::<BTreeSet<_>>().len(),
            step_ids.len()
        );
    }

    #[test]
    fn default_scopes_follow_oidc_conventions() {
        let blueprint = blueprint();
        let bound = |binding| {
            blueprint
                .client_scopes
                .iter()
                .filter(|s| blueprint.realm.defaults.client_scopes.get(&s.id) == Some(&binding))
                .map(|s| s.name.to_string())
                .collect::<BTreeSet<_>>()
        };
        let names = |names: &[&str]| {
            names
                .iter()
                .map(ToString::to_string)
                .collect::<BTreeSet<_>>()
        };
        assert_eq!(
            bound(ScopeBinding::Default),
            names(&[
                scope::ACR,
                scope::BASIC,
                scope::EMAIL,
                scope::PROFILE,
                scope::ROLES,
                scope::WEB_ORIGINS
            ])
        );
        assert_eq!(
            bound(ScopeBinding::Optional),
            names(&[
                scope::ADDRESS,
                scope::CLIENT_DELEGATION,
                scope::OFFLINE_ACCESS,
                scope::ORGANIZATION,
                scope::PHONE,
                scope::USER_DELEGATION
            ])
        );
        assert!(
            blueprint
                .roles
                .iter()
                .any(|r| r.name == format!("{DEFAULT_ROLES_PREFIX}acme").as_str())
        );
    }

    #[test]
    fn only_admin_realms_hold_the_admin_ui_client() {
        let admin_ui = |administration| {
            RealmBlueprint::administering(blueprint().realm, administration)
                .clients
                .into_iter()
                .find(is_admin_ui)
        };
        assert!(admin_ui(Administration::Realm).is_none());
        for administration in [Administration::Tenant, Administration::AllTenants] {
            let client = admin_ui(administration).unwrap();
            assert!(client.oidc().unwrap().redirect_uris.is_empty());
        }
        let ui = AdminUi {
            redirect_uris: BTreeSet::from([
                url::Url::parse("https://admin.example.com/callback").unwrap()
            ]),
            ..AdminUi::default()
        };
        let configured = RealmBlueprint::administering(blueprint().realm, Administration::Tenant)
            .with_admin_ui(&ui);
        let client = configured.clients.iter().find(|c| is_admin_ui(c)).unwrap();
        assert_eq!(client.oidc().unwrap().redirect_uris, ui.redirect_uris);
    }

    #[test]
    fn admin_realms_hold_the_roles_of_what_they_administer() {
        let names = |administration| -> BTreeSet<String> {
            let blueprint = RealmBlueprint::administering(blueprint().realm, administration);
            let realm_admin = blueprint
                .roles
                .iter()
                .find(|r| r.name == admin_role::REALM_ADMIN)
                .unwrap();
            blueprint
                .roles
                .iter()
                .filter(|r| realm_admin.composites.contains(&r.id))
                .map(|r| r.name.to_string())
                .collect()
        };
        let realm = names(Administration::Realm);
        let tenant = names(Administration::Tenant);
        let all = names(Administration::AllTenants);
        let added = |wider: &BTreeSet<String>, narrower: &BTreeSet<String>| {
            wider.difference(narrower).cloned().collect::<Vec<_>>()
        };
        assert!(!realm.contains(admin_role::MANAGE_REALMS));
        assert_eq!(
            added(&tenant, &realm),
            [admin_role::MANAGE_REALMS, admin_role::VIEW_REALMS]
        );
        assert_eq!(
            added(&all, &tenant),
            [admin_role::MANAGE_TENANTS, admin_role::VIEW_TENANTS]
        );
    }

    #[test]
    fn every_user_gets_the_roles_to_view_and_manage_their_account() {
        let blueprint = blueprint();
        let [.., account] = blueprint.clients.as_slice() else {
            panic!("expected the account client last");
        };
        assert_eq!(account.client_id, ACCOUNT_CLIENT_ID);
        assert!(account.oidc().is_some_and(|o| o.grant_types.is_empty()));
        let names = |ids: &BTreeSet<RoleId>| -> BTreeSet<&str> {
            blueprint
                .roles
                .iter()
                .filter(|r| ids.contains(&r.id))
                .map(|r| r.name.as_str())
                .collect()
        };
        let roles: BTreeSet<RoleId> = blueprint
            .roles
            .iter()
            .filter(|r| r.container == RoleContainer::Client(account.id))
            .map(|r| r.id)
            .collect();
        assert_eq!(
            names(&roles),
            BTreeSet::from([
                account_role::VIEW_PROFILE,
                account_role::MANAGE_ACCOUNT,
                account_role::DELETE_ACCOUNT,
            ])
        );
        let defaults = blueprint
            .roles
            .iter()
            .find(|r| Some(r.id) == blueprint.realm.defaults.role_id)
            .unwrap();
        let defaults: BTreeSet<RoleId> = defaults.composites.iter().copied().collect();
        assert_eq!(
            names(&defaults.intersection(&roles).copied().collect()),
            BTreeSet::from([account_role::VIEW_PROFILE, account_role::MANAGE_ACCOUNT])
        );
    }

    #[test]
    fn realm_management_holds_the_admin_roles() {
        let blueprint = blueprint();
        let [management, cli, _] = blueprint.clients.as_slice() else {
            panic!("expected the management, admin CLI and account clients");
        };
        assert_eq!(cli.client_id, admin_cli::CLIENT_ID);
        assert_eq!(cli.authentication, ClientAuthentication::None);
        assert!(
            cli.oidc()
                .is_some_and(|o| o.grant_types == BTreeSet::from([GrantType::DeviceCode]))
        );
        assert_eq!(management.client_id, management::CLIENT_ID);
        assert_eq!(
            management.id,
            built_in_client(blueprint.realm.id, management::CLIENT_ID)
        );
        assert!(management.oidc().is_some_and(|o| o.grant_types.is_empty()));
        let admin_roles: Vec<&Role> = blueprint
            .roles
            .iter()
            .filter(|r| r.container == RoleContainer::Client(management.id))
            .collect();
        let names: BTreeSet<&str> = admin_roles.iter().map(|r| r.name.as_str()).collect();
        assert_eq!(
            names,
            BTreeSet::from([
                admin_role::REALM_ADMIN,
                admin_role::VIEW_REALM,
                admin_role::MANAGE_REALM,
                admin_role::VIEW_CLIENTS,
                admin_role::MANAGE_CLIENTS,
                admin_role::VIEW_USERS,
                admin_role::MANAGE_USERS,
                admin_role::VIEW_EVENTS,
                admin_role::MANAGE_EVENTS,
                admin_role::VIEW_ORGANIZATIONS,
                admin_role::MANAGE_ORGANIZATIONS,
                admin_role::VIEW_IDENTITY_PROVIDERS,
                admin_role::MANAGE_IDENTITY_PROVIDERS,
                admin_role::IMPERSONATION,
                admin_role::QUERY_USERS,
                admin_role::QUERY_GROUPS,
                admin_role::QUERY_CLIENTS,
                admin_role::QUERY_REALMS,
            ])
        );
        let realm_admin = admin_roles
            .iter()
            .find(|r| r.name == admin_role::REALM_ADMIN)
            .unwrap();
        assert_eq!(
            realm_admin.id,
            built_in_client_role(
                blueprint.realm.id,
                management::CLIENT_ID,
                admin_role::REALM_ADMIN
            )
        );
        assert_eq!(
            realm_admin.composites,
            admin_roles
                .iter()
                .filter(|r| r.id != realm_admin.id)
                .map(|r| r.id)
                .collect()
        );
    }
}
