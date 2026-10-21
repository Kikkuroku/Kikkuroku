mod actions;
mod flows;
mod mappers;
mod scopes;

use kc_model::realm::{FlowBindings, RealmDefaults};
use kc_model::vocabulary::role::{DEFAULT_ROLES_PREFIX, OFFLINE_ACCESS};
use kc_model::{
    AuthenticationFlow, ClientScope, Realm, RealmId, RequiredAction, Role, RoleId, RoleName,
};

use crate::vocabulary::{id_namespace, separator};

/// Id of the built-in realm role `name` (`offline_access`, `default-roles-<realm>`).
pub fn built_in_role(realm: RealmId, name: &str) -> RoleId {
    RoleId::derived(realm, &derivation_name(id_namespace::ROLE, name))
}

/// The name the id of the built-in entity `name` in `namespace` is derived from.
fn derivation_name(namespace: &str, name: &str) -> String {
    [namespace, separator::ID_NAMESPACE, name].concat()
}

/// Everything a new realm starts with. Pure: ids of built-in entities are derived from the
/// realm id, so the same realm always yields the same blueprint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RealmBlueprint {
    /// The realm wired to the built-in entities below.
    pub realm: Realm,
    /// Ordered so that composites come after the roles they contain.
    pub roles: Vec<Role>,
    pub client_scopes: Vec<ClientScope>,
    pub flows: Vec<AuthenticationFlow>,
    pub required_actions: Vec<RequiredAction>,
}

impl RealmBlueprint {
    #[must_use]
    #[expect(
        clippy::missing_panics_doc,
        reason = "built-in names are valid for every realm name"
    )]
    pub fn new(realm: Realm) -> Self {
        let context = realm.context();
        let role = |name: &str| {
            Role::realm_role(
                built_in_role(realm.id, name),
                context,
                RoleName::parse(name).expect("built-in role names are valid"),
            )
        };
        let offline_access = role(OFFLINE_ACCESS).with_description("Offline tokens");
        let default_roles = role(&format!(
            "{DEFAULT_ROLES_PREFIX}{}",
            realm.name.as_str().to_lowercase()
        ))
        .with_description("Roles every user of the realm gets")
        .with_composites([offline_access.id]);
        let scopes = scopes::built_in_scopes(context, offline_access.id);
        let flows = flows::built_in_flows(context);
        let realm = Realm {
            flows: FlowBindings {
                first_broker_login: realm.flows.first_broker_login,
                ..flows.bindings
            },
            defaults: RealmDefaults {
                role_id: Some(default_roles.id),
                client_scopes: scopes.iter().map(|s| (s.scope.id, s.binding)).collect(),
                ..realm.defaults
            },
            ..realm
        };
        Self {
            required_actions: actions::built_in_actions(context),
            roles: vec![offline_access, default_roles],
            client_scopes: scopes.into_iter().map(|s| s.scope).collect(),
            flows: flows.flows,
            realm,
        }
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
    use std::collections::BTreeSet;

    use kc_model::vocabulary::scope;
    use kc_model::{RealmId, ScopeBinding, TenantContext, TenantId};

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
                scope::OFFLINE_ACCESS,
                scope::ORGANIZATION,
                scope::PHONE
            ])
        );
        assert!(
            blueprint
                .roles
                .iter()
                .any(|r| r.name == format!("{DEFAULT_ROLES_PREFIX}acme").as_str())
        );
    }
}
