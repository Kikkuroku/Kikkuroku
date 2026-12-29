use kc_core::user_profile::ValidatorRegistry;
use std::collections::{BTreeMap, BTreeSet};

use kc_broker::Presets;
use kc_crypto::{HashVerifiers, PasswordHashing};
use kc_model::authz::{DecisionStrategy, PolicyOwner, PolicyRule};
use kc_model::validation::{Refusals, Validated};
use kc_model::vocabulary::flow;
use kc_model::vocabulary::required_action::UPDATE_PASSWORD;
use kc_model::{
    AuthenticationFlowId, ClientScopeId, Group, GroupId, IdentityProviderConfig, IdpHardcodedGroup,
    IdpHardcodedRole, IdpMapping, MapperContainer, ProviderClientAuthentication, Realm, RealmId,
    Role, RoleContainer, RoleId, ScopeContainer, TenantContext, TenantId, Timestamp, UserOrigin,
};
use serde_json::{Value, json};

use super::*;
use crate::transfer::snapshot::{GroupPath, RoleKey, ServiceAccount, group_paths};

const SECRET: &str = "a-secret-of-at-least-thirty-two-characters";

fn snapshot() -> Snapshot {
    let realm = Realm::new(
        RealmId::generate(),
        TenantContext::new(TenantId::generate()),
        "shop".parse().unwrap(),
    );
    Snapshot {
        realm,
        scopes: BTreeMap::new(),
        clients: BTreeMap::new(),
        roles: BTreeMap::new(),
        groups: BTreeMap::new(),
        users: BTreeMap::new(),
        service_accounts: BTreeMap::new(),
        enabled_actions: BTreeSet::from([UPDATE_PASSWORD.parse().unwrap()]),
        organizations: BTreeMap::new(),
        organization_groups: BTreeMap::new(),
        policies: BTreeMap::new(),
        permissions: BTreeMap::new(),
        flows: BTreeMap::from([(
            flow::BROWSER.parse().unwrap(),
            AuthenticationFlowId::generate(),
        )]),
        identity_providers: BTreeMap::new(),
        idp_mappers: BTreeMap::new(),
        localization: BTreeMap::new(),
        servers: BTreeMap::new(),
    }
}

fn document(content: &Value) -> RealmDocument {
    let realm = json!({"version": 1, "realm": {"name": "shop"}});
    let merged = realm
        .as_object()
        .unwrap()
        .clone()
        .into_iter()
        .chain(content.as_object().unwrap().clone())
        .collect();
    serde_json::from_value(Value::Object(merged)).unwrap()
}

fn planned(content: &Value, snapshot: &Snapshot, strategy: ImportStrategy) -> Validated<Plan> {
    let policy = ImportPolicy {
        strategy,
        pruning: Pruning::Keep,
    };
    plan(
        &document(content),
        snapshot,
        policy,
        &Presets::built_in(),
        &ValidatorRegistry::new(),
        &HashVerifiers::built_in(),
        Timestamp::now(),
    )
}

fn pruned(content: &Value, snapshot: &Snapshot, strategy: ImportStrategy) -> Plan {
    let policy = ImportPolicy {
        strategy,
        pruning: Pruning::DeleteImported,
    };
    plan(
        &document(content),
        snapshot,
        policy,
        &Presets::built_in(),
        &ValidatorRegistry::new(),
        &HashVerifiers::built_in(),
        Timestamp::now(),
    )
    .unwrap()
}

/// A realm holding what `content` imports.
fn holding(content: &Value) -> Snapshot {
    let empty = snapshot();
    let plan = planned(content, &empty, ImportStrategy::Fail).unwrap();
    stored(empty, &plan.steps)
}

/// `snapshot` once `steps` are stored, as far as a snapshot shows them.
fn stored(snapshot: Snapshot, steps: &[Step]) -> Snapshot {
    steps.iter().fold(snapshot, store)
}

#[expect(clippy::too_many_lines, reason = "one arm per kind of step")]
fn store(snapshot: Snapshot, step: &Step) -> Snapshot {
    match step {
        Step::UpdateRealm(realm) => Snapshot {
            realm: realm.as_ref().clone(),
            ..snapshot
        },
        Step::CreateClientScope(scope) | Step::UpdateClientScope(scope) => {
            let mut scopes = snapshot.scopes.clone();
            scopes.insert(scope.name.clone(), scope.clone());
            Snapshot { scopes, ..snapshot }
        }
        Step::CreateRole(role) | Step::UpdateRole(role) => {
            let mut roles = snapshot.roles.clone();
            roles.insert(role_key(&snapshot, role), role.clone());
            Snapshot { roles, ..snapshot }
        }
        Step::CreateClient(client) | Step::UpdateClient(client) => {
            let mut clients = snapshot.clients.clone();
            clients.insert(client.client_id.clone(), client.clone());
            Snapshot {
                clients,
                ..snapshot
            }
        }
        Step::CreateUser(user) => store_user(snapshot, user),
        Step::GrantRole { user, role } => with_account_roles(snapshot, *user, &|roles| {
            roles.insert(*role);
        }),
        Step::RevokeRole { user, role } => with_account_roles(snapshot, *user, &|roles| {
            roles.remove(role);
        }),
        Step::CreateGroup(group) | Step::UpdateGroup(group) if group.organization_id.is_some() => {
            store_organization_group(snapshot, group)
        }
        Step::CreateOrganization(organization) | Step::UpdateOrganization(organization) => {
            store_organization(snapshot, organization)
        }
        Step::CreateGroup(group) | Step::UpdateGroup(group) => with_groups(snapshot, &|groups| {
            groups
                .into_iter()
                .filter(|other| other.id != group.id)
                .chain([group.clone()])
                .collect()
        }),
        Step::DeleteGroup(id) => with_groups(snapshot, &|groups| {
            groups.into_iter().filter(|group| group.id != *id).collect()
        }),
        Step::DeleteClient(_) | Step::DeleteRole(_) | Step::DeleteClientScope(_) => {
            store_deletion(snapshot, step)
        }
        Step::CreatePolicy(policy) | Step::UpdatePolicy(policy)
            if policy.owner != PolicyOwner::Realm =>
        {
            store_served(snapshot, step)
        }
        Step::CreateResourceScope(_)
        | Step::UpdateResourceScope(_)
        | Step::CreateResource(_)
        | Step::UpdateResource(_)
        | Step::CreateResourcePermission(_)
        | Step::UpdateResourcePermission(_)
        | Step::DeleteResourcePermission(..)
        | Step::DeleteResource(..)
        | Step::DeleteResourceScope(..)
        | Step::DeletePolicy(PolicyOwner::ResourceServer(_), _) => store_served(snapshot, step),
        Step::CreatePolicy(policy) | Step::UpdatePolicy(policy) => {
            let mut policies = snapshot.policies.clone();
            policies.insert(policy.name.clone(), policy.clone());
            Snapshot {
                policies,
                ..snapshot
            }
        }
        Step::CreatePermission(permission) | Step::UpdatePermission(permission) => {
            let mut permissions = snapshot.permissions.clone();
            permissions.insert(permission.name.clone(), permission.clone());
            Snapshot {
                permissions,
                ..snapshot
            }
        }
        Step::DeletePolicy(_, id) => Snapshot {
            policies: snapshot
                .policies
                .iter()
                .filter(|(_, policy)| policy.id != *id)
                .map(|(name, policy)| (name.clone(), policy.clone()))
                .collect(),
            ..snapshot
        },
        Step::DeletePermission(id) => Snapshot {
            permissions: snapshot
                .permissions
                .iter()
                .filter(|(_, permission)| permission.id != *id)
                .map(|(name, permission)| (name.clone(), permission.clone()))
                .collect(),
            ..snapshot
        },
        Step::CreateCredential(_)
        | Step::SetPassword { .. }
        | Step::JoinGroup { .. }
        | Step::JoinOrganization(_)
        | Step::LinkIdentity(_)
        | Step::GrantConsent(_) => snapshot,
        Step::PutTexts(_)
        | Step::CreateIdentityProvider(_)
        | Step::UpdateIdentityProvider(_)
        | Step::CreateIdpMapper(_)
        | Step::UpdateIdpMapper(_)
        | Step::DeleteIdpMapper(_)
        | Step::DeleteIdentityProvider(_) => store_brokering(snapshot, step),
    }
}

/// `snapshot` once `step` stored texts, an identity provider or one of its mappers.
fn store_brokering(snapshot: Snapshot, step: &Step) -> Snapshot {
    match step {
        Step::PutTexts(texts) => {
            let mut localization = snapshot.localization.clone();
            localization.insert(texts.locale.clone(), texts.clone());
            Snapshot {
                localization,
                ..snapshot
            }
        }
        Step::CreateIdentityProvider(provider) | Step::UpdateIdentityProvider(provider) => {
            let mut identity_providers = snapshot.identity_providers.clone();
            identity_providers.insert(provider.alias.clone(), provider.as_ref().clone());
            Snapshot {
                identity_providers,
                ..snapshot
            }
        }
        Step::CreateIdpMapper(mapper) | Step::UpdateIdpMapper(mapper) => {
            let mut idp_mappers = snapshot.idp_mappers.clone();
            idp_mappers
                .entry(mapper.identity_provider.clone())
                .or_default()
                .insert(mapper.name.clone(), mapper.clone());
            Snapshot {
                idp_mappers,
                ..snapshot
            }
        }
        Step::DeleteIdpMapper(id) => Snapshot {
            idp_mappers: snapshot
                .idp_mappers
                .iter()
                .map(|(alias, mappers)| {
                    let kept = mappers
                        .iter()
                        .filter(|(_, mapper)| mapper.id != *id)
                        .map(|(name, mapper)| (name.clone(), mapper.clone()))
                        .collect();
                    (alias.clone(), kept)
                })
                .collect(),
            ..snapshot
        },
        Step::DeleteIdentityProvider(id) => {
            let deleted = snapshot
                .identity_providers
                .values()
                .find(|provider| provider.id == *id)
                .map(|provider| provider.alias.clone());
            Snapshot {
                identity_providers: snapshot
                    .identity_providers
                    .iter()
                    .filter(|(_, provider)| provider.id != *id)
                    .map(|(alias, provider)| (alias.clone(), provider.clone()))
                    .collect(),
                idp_mappers: snapshot
                    .idp_mappers
                    .iter()
                    .filter(|(alias, _)| Some(*alias) != deleted.as_ref())
                    .map(|(alias, mappers)| (alias.clone(), mappers.clone()))
                    .collect(),
                ..snapshot
            }
        }
        _ => snapshot,
    }
}

fn store_organization(snapshot: Snapshot, organization: &Organization) -> Snapshot {
    let mut organizations = snapshot.organizations.clone();
    organizations.insert(organization.alias.clone(), organization.clone());
    Snapshot {
        organizations,
        ..snapshot
    }
}

/// `snapshot` once `group`, a group of an organization it holds, is stored.
fn store_organization_group(snapshot: Snapshot, group: &Group) -> Snapshot {
    let Some(alias) = snapshot
        .organizations
        .values()
        .find(|organization| Some(organization.id) == group.organization_id)
        .map(|organization| organization.alias.clone())
    else {
        return snapshot;
    };
    let held = snapshot
        .organization_groups
        .get(&alias)
        .cloned()
        .unwrap_or_default()
        .into_values()
        .filter(|other| other.id != group.id)
        .chain([group.clone()])
        .collect();
    let mut organization_groups = snapshot.organization_groups.clone();
    organization_groups.insert(alias, group_paths(held));
    Snapshot {
        organization_groups,
        ..snapshot
    }
}

fn role_key(snapshot: &Snapshot, role: &Role) -> RoleKey {
    let client = match role.container {
        RoleContainer::Realm => None,
        RoleContainer::Client(id) => snapshot
            .clients
            .values()
            .find(|client| client.id == id)
            .map(|client| client.client_id.clone()),
    };
    (client, role.name.clone())
}

fn store_user(snapshot: Snapshot, user: &User) -> Snapshot {
    let mut users = snapshot.users.clone();
    users.insert(user.username.clone(), user.id);
    let mut service_accounts = snapshot.service_accounts.clone();
    if let UserOrigin::ServiceAccount(client) = user.origin {
        service_accounts.insert(
            client,
            ServiceAccount {
                user: user.id,
                roles: BTreeSet::new(),
            },
        );
    }
    Snapshot {
        users,
        service_accounts,
        ..snapshot
    }
}

fn with_account_roles(
    snapshot: Snapshot,
    user: UserId,
    change: &dyn Fn(&mut BTreeSet<RoleId>),
) -> Snapshot {
    Snapshot {
        service_accounts: snapshot
            .service_accounts
            .into_iter()
            .map(|(client, mut account)| {
                if account.user == user {
                    change(&mut account.roles);
                }
                (client, account)
            })
            .collect(),
        ..snapshot
    }
}

fn with_groups(snapshot: Snapshot, change: &dyn Fn(Vec<Group>) -> Vec<Group>) -> Snapshot {
    Snapshot {
        groups: group_paths(change(snapshot.groups.clone().into_values().collect())),
        ..snapshot
    }
}

fn store_deletion(snapshot: Snapshot, step: &Step) -> Snapshot {
    let Snapshot {
        scopes,
        clients,
        roles,
        ..
    } = snapshot.clone();
    match step {
        Step::DeleteClient(id) => Snapshot {
            clients: clients
                .into_iter()
                .filter(|(_, client)| client.id != *id)
                .collect(),
            roles: roles
                .into_iter()
                .filter(|(_, role)| role.container != RoleContainer::Client(*id))
                .collect(),
            ..snapshot
        },
        Step::DeleteRole(id) => Snapshot {
            roles: roles
                .into_iter()
                .filter(|(_, role)| role.id != *id)
                .collect(),
            ..snapshot
        },
        Step::DeleteClientScope(id) => Snapshot {
            scopes: scopes
                .into_iter()
                .filter(|(_, scope)| scope.id != *id)
                .collect(),
            ..snapshot
        },
        _ => snapshot,
    }
}

fn fields(errors: &Refusals) -> Vec<String> {
    errors.iter().map(|error| error.at().to_string()).collect()
}

/// `snapshot` once a step of a resource server is stored.
fn store_served(snapshot: Snapshot, step: &Step) -> Snapshot {
    let mut servers = snapshot.servers.clone();
    match step {
        Step::CreateResourceScope(scope) | Step::UpdateResourceScope(scope) => {
            let held = servers.entry(scope.server).or_default();
            held.scopes.retain(|_, other| other.id != scope.id);
            held.scopes.insert(scope.name.clone(), scope.clone());
        }
        Step::CreateResource(resource) | Step::UpdateResource(resource) => {
            let held = servers.entry(resource.server).or_default();
            held.resources.retain(|_, other| other.id != resource.id);
            held.resources
                .insert(resource.name.clone(), resource.clone());
        }
        Step::CreatePolicy(policy) | Step::UpdatePolicy(policy) => {
            if let PolicyOwner::ResourceServer(server) = policy.owner {
                let held = servers.entry(server).or_default();
                held.policies.retain(|_, other| other.id != policy.id);
                held.policies.insert(policy.name.clone(), policy.clone());
            }
        }
        Step::CreateResourcePermission(permission) | Step::UpdateResourcePermission(permission) => {
            let held = servers.entry(permission.server).or_default();
            held.permissions
                .retain(|_, other| other.id != permission.id);
            held.permissions
                .insert(permission.name.clone(), permission.clone());
        }
        Step::DeleteResourcePermission(server, id) => {
            servers
                .entry(server.server())
                .or_default()
                .permissions
                .retain(|_, permission| permission.id != *id);
        }
        Step::DeleteResource(server, id) => {
            servers
                .entry(server.server())
                .or_default()
                .resources
                .retain(|_, resource| resource.id != *id);
        }
        Step::DeleteResourceScope(server, id) => {
            servers
                .entry(server.server())
                .or_default()
                .scopes
                .retain(|_, scope| scope.id != *id);
        }
        Step::DeletePolicy(PolicyOwner::ResourceServer(server), id) => {
            servers
                .entry(*server)
                .or_default()
                .policies
                .retain(|_, policy| policy.id != *id);
        }
        _ => {}
    }
    Snapshot {
        servers,
        ..snapshot
    }
}

/// A short name for each step, to check their order.
fn outline(steps: &[Step]) -> Vec<String> {
    steps
        .iter()
        .map(|step| match step {
            Step::UpdateRealm(realm) => format!("update realm {}", realm.name),
            Step::CreateClientScope(scope) => format!("create scope {}", scope.name),
            Step::CreateRole(role) => format!("create role {}", role.name),
            Step::CreateClient(client) => format!("create client {}", client.client_id),
            Step::CreateUser(user) => format!("create user {}", user.username),
            Step::UpdateRole(role) => format!("update role {}", role.name),
            Step::UpdateClientScope(scope) => format!("update scope {}", scope.name),
            Step::UpdateClient(client) => format!("update client {}", client.client_id),
            Step::CreateGroup(group) => format!("create group {}", group.name),
            Step::UpdateGroup(group) => format!("update group {}", group.name),
            Step::CreateCredential(_) => "create password".to_owned(),
            Step::SetPassword { .. } => "set password".to_owned(),
            Step::GrantRole { .. } => "grant role".to_owned(),
            Step::RevokeRole { .. } => "revoke role".to_owned(),
            Step::JoinGroup { .. } => "join group".to_owned(),
            Step::LinkIdentity(link) => format!("link {}", link.identity_provider),
            Step::GrantConsent(_) => "grant consent".to_owned(),
            Step::DeleteGroup(_) => "delete group".to_owned(),
            Step::DeleteClient(_) => "delete client".to_owned(),
            Step::DeleteRole(_) => "delete role".to_owned(),
            Step::DeleteClientScope(_) => "delete scope".to_owned(),
            Step::CreatePolicy(policy) => format!("create policy {}", policy.name),
            Step::UpdatePolicy(policy) => format!("update policy {}", policy.name),
            Step::CreatePermission(permission) => format!("create permission {}", permission.name),
            Step::UpdatePermission(permission) => format!("update permission {}", permission.name),
            Step::DeletePermission(_) => "delete permission".to_owned(),
            Step::DeletePolicy(..) => "delete policy".to_owned(),
            Step::CreateResourceScope(scope) => format!("create resource scope {}", scope.name),
            Step::UpdateResourceScope(scope) => format!("update resource scope {}", scope.name),
            Step::CreateResource(resource) => format!("create resource {}", resource.name),
            Step::UpdateResource(resource) => format!("update resource {}", resource.name),
            Step::CreateResourcePermission(permission) => {
                format!("create resource permission {}", permission.name)
            }
            Step::UpdateResourcePermission(permission) => {
                format!("update resource permission {}", permission.name)
            }
            Step::DeleteResourcePermission(..) => "delete resource permission".to_owned(),
            Step::DeleteResource(..) => "delete resource".to_owned(),
            Step::DeleteResourceScope(..) => "delete resource scope".to_owned(),
            Step::PutTexts(texts) => format!("put texts {}", texts.locale),
            Step::CreateIdentityProvider(provider) => {
                format!("create identity provider {}", provider.alias)
            }
            Step::UpdateIdentityProvider(provider) => {
                format!("update identity provider {}", provider.alias)
            }
            Step::CreateIdpMapper(mapper) => format!("create idp mapper {}", mapper.name),
            Step::UpdateIdpMapper(mapper) => format!("update idp mapper {}", mapper.name),
            Step::DeleteIdpMapper(_) => "delete idp mapper".to_owned(),
            Step::DeleteIdentityProvider(_) => "delete identity provider".to_owned(),
            Step::CreateOrganization(organization) => {
                format!("create organization {}", organization.alias)
            }
            Step::UpdateOrganization(organization) => {
                format!("update organization {}", organization.alias)
            }
            Step::JoinOrganization(_) => "join organization".to_owned(),
        })
        .collect()
}

fn shop() -> Value {
    let hash = PasswordHashing {
        memory_kib: 64,
        iterations: 1,
        parallelism: 1,
    }
    .hash("jane's password")
    .unwrap();
    json!({
        "clientScopes": [{
            "name": "billing",
            "scopeMappings": {"realm": ["reader"]},
            "protocolMappers": {"reader": {"mapping": {"type": "hardcoded_role", "role": {"name": "reader"}}}},
        }],
        "roles": [{"name": "admin", "composites": {"realm": ["reader"]}}, {"name": "reader"}],
        "clients": [
            {"clientId": "web", "oidc": {"redirectUris": ["https://shop.example.com/cb"]},
             "clientScopes": {"billing": "default"},
             "roles": [{"name": "editor", "composites": {"realm": ["reader"]}}],
             "scopeMappings": {"clients": {"web": ["editor"]}},
             "protocolMappers": {"audience": {"mapping": {"type": "client_audience", "client": "backend"}}}},
            {"clientId": "backend",
             "authentication": {"method": "client_secret", "secret": SECRET},
             "oidc": {"grantTypes": ["client_credentials"]},
             "serviceAccountRoles": {"realm": ["admin"]}},
        ],
        "groups": [{"name": "staff", "roles": {"clients": {"web": ["editor"]}},
                    "subGroups": [{"name": "leads"}]}],
        "users": [{"username": "jane", "email": "jane@example.com",
                   "password": {"hash": hash.as_phc(), "temporary": true},
                   "roles": {"realm": ["reader"]}, "groups": ["/staff/leads"]}],
    })
}

#[test]
fn documents_become_creations_in_dependency_order() {
    let snapshot = snapshot();
    let plan = planned(&shop(), &snapshot, ImportStrategy::Fail).unwrap();
    assert_eq!(
        outline(&plan.steps),
        [
            "create scope billing",
            "create role admin",
            "create role reader",
            "create client web",
            "create client backend",
            "create role editor",
            "update role admin",
            "update role editor",
            "update scope billing",
            "update client web",
            "create user service-account-backend",
            "grant role",
            "create group staff",
            "create group leads",
            "create user jane",
            "create password",
            "grant role",
            "join group",
        ]
    );
    assert_eq!(plan.entries.skipped, []);
    assert_eq!(plan.entries.created.len(), 9);
}

#[test]
fn references_resolve_to_the_ids_of_the_new_entities() {
    let snapshot = snapshot();
    let plan = planned(&shop(), &snapshot, ImportStrategy::Fail).unwrap();
    let role = |name: &str| {
        plan.steps
            .iter()
            .find_map(|step| match step {
                Step::CreateRole(role) if role.name == name => Some(role.id),
                _ => None,
            })
            .unwrap()
    };
    let client = |client_id: &str| {
        plan.steps
            .iter()
            .find_map(|step| match step {
                Step::CreateClient(client) if client.client_id == client_id => Some(client.clone()),
                _ => None,
            })
            .unwrap()
    };
    let scope = plan
        .steps
        .iter()
        .find_map(|step| match step {
            Step::UpdateClientScope(scope) => Some(scope.clone()),
            _ => None,
        })
        .unwrap();
    assert_eq!(scope.scope_mappings(), &BTreeSet::from([role("reader")]));
    let web = client("web");
    assert_eq!(
        web.client_scopes
            .keys()
            .copied()
            .collect::<Vec<ClientScopeId>>(),
        [scope.id]
    );
    assert_eq!(
        web.protocol_mappers()["audience"].mapping.reference(),
        Some(kc_model::MappingReference::Client(client("backend").id))
    );
    let grants: Vec<(UserId, RoleId)> = plan
        .steps
        .iter()
        .filter_map(|step| match step {
            Step::GrantRole { user, role } => Some((*user, *role)),
            _ => None,
        })
        .collect();
    assert_eq!(grants[0].1, role("admin"));
    assert_eq!(grants[1].1, role("reader"));
    let user = plan
        .steps
        .iter()
        .find_map(|step| match step {
            Step::CreateUser(user) if user.username == "jane" => Some(user.clone()),
            _ => None,
        })
        .unwrap();
    assert!(user.required_actions.contains(UPDATE_PASSWORD));
}

#[test]
fn the_same_document_yields_the_same_plan() {
    let snapshot = snapshot();
    let now = Timestamp::now();
    let document = document(&shop());
    let policy = ImportPolicy::default();
    assert_eq!(
        plan(
            &document,
            &snapshot,
            policy,
            &Presets::built_in(),
            &ValidatorRegistry::new(),
            &HashVerifiers::built_in(),
            now,
        ),
        plan(
            &document,
            &snapshot,
            policy,
            &Presets::built_in(),
            &ValidatorRegistry::new(),
            &HashVerifiers::built_in(),
            now,
        )
    );
}

#[test]
fn unknown_references_and_invalid_entities_are_field_errors() {
    let snapshot = snapshot();
    let errors = planned(
        &json!({
            "clientScopes": [{"name": "billing",
                "protocolMappers": {"x": {"mapping": {"type": "hardcoded_role", "role": {"name": "ghost"}}}}}],
            "roles": [{"name": "admin", "composites": {"clients": {"nowhere": ["x"]}}}],
            "clients": [
                {"clientId": "backend", "authentication": {"method": "client_secret", "secret": SECRET},
                 "oidc": {"grantTypes": ["client_credentials"]}, "clientScopes": {"ghost": "default"}},
                {"clientId": "web", "oidc": {"redirectUris": ["https://shop.example.com/cb"]},
                 "clientScopes": {"missing": "default"},
                 "serviceAccountRoles": {"realm": ["admin"]}},
            ],
            "users": [{"username": "jane", "password": {"hash": "$md5$abc"}, "groups": ["/none", "x"]}],
        }),
        &snapshot,
        ImportStrategy::Fail,
    )
    .unwrap_err();
    assert_eq!(
        fields(&errors),
        [
            "clientScopes[0].protocolMappers.x.mapping.role",
            "roles[0].composites",
            "clients[0].clientScopes",
            "clients[1].clientScopes",
            "clients[1].serviceAccountRoles",
            "users[0].password.hash",
            "users[0].groups",
            "users[0].groups",
        ]
    );
    assert_eq!(errors[1].arguments(), ["x", "nowhere"]);
}

#[test]
fn password_hashes_costing_more_than_a_login_may_spend_are_refused() {
    let errors = planned(
        &json!({"users": [{"username": "jane", "password": {
            "hash": "$argon2id$v=19$m=4194304,t=1,p=1$c2FsdHNhbHQ$aGFzaGhhc2hoYXNoaGFzaA",
        }}]}),
        &snapshot(),
        ImportStrategy::Fail,
    )
    .unwrap_err();
    assert_eq!(fields(&errors), ["users[0].password.hash"]);
}

#[test]
fn repeated_keys_are_refused_before_anything_is_planned() {
    let errors = planned(
        &json!({
            "roles": [{"name": "reader"}, {"name": "reader"}],
            "clients": [{"clientId": "web", "roles": [{"name": "a"}, {"name": "a"}]}],
            "groups": [{"name": "staff", "subGroups": [{"name": "x"}, {"name": "x"}]}],
        }),
        &snapshot(),
        ImportStrategy::Fail,
    )
    .unwrap_err();
    assert_eq!(
        fields(&errors),
        [
            "roles[1].name",
            "clients[0].roles[1].name",
            "groups[0].subGroups[1].name",
        ]
    );
}

#[test]
fn entities_the_realm_holds_are_refused_or_skipped_with_what_they_nest() {
    let snapshot = holding(&json!({
        "clients": [{"clientId": "web", "roles": [{"name": "viewer"}],
                     "oidc": {"redirectUris": ["https://shop.example.com/cb"]}}],
        "groups": [{"name": "staff"}],
    }));
    let content = json!({
        "clients": [{"clientId": "web", "roles": [{"name": "editor"}]}],
        "groups": [{"name": "staff", "subGroups": [{"name": "leads"}]}, {"name": "sales"}],
        "users": [{"username": "jane", "roles": {"clients": {"web": ["viewer"]}}}],
    });
    let refused = planned(&content, &snapshot, ImportStrategy::Fail).unwrap_err();
    assert_eq!(fields(&refused), ["clients[0].clientId", "groups[0].name"]);

    let plan = planned(&content, &snapshot, ImportStrategy::Skip).unwrap();
    assert_eq!(
        outline(&plan.steps),
        ["create group sales", "create user jane", "grant role"]
    );
    assert_eq!(
        serde_json::to_value(&plan.entries.skipped).unwrap(),
        json!([{"kind": "client", "clientId": "web"}, {"kind": "group", "path": "/staff"}])
    );
}

#[test]
fn plain_passwords_follow_the_realm_policy_and_are_hashed_later() {
    let base = snapshot();
    let policy = kc_model::realm::PasswordPolicy {
        min_length: std::num::NonZeroU32::new(10),
        not_username: true,
        ..base.realm.credentials.password.clone()
    };
    let snapshot = Snapshot {
        realm: Realm {
            credentials: kc_model::realm::CredentialPolicies {
                password: policy,
                ..base.realm.credentials.clone()
            },
            ..base.realm.clone()
        },
        ..base
    };
    let weak = planned(
        &json!({"users": [{"username": "jane", "password": {"value": "jane"}}]}),
        &snapshot,
        ImportStrategy::Fail,
    )
    .unwrap_err();
    assert_eq!(
        fields(&weak),
        [
            "users[0].password.value",
            "users[0].password.value",
            "users[0].password.value"
        ]
    );
    assert_eq!(weak[0].key(), "invalidPasswordMinLengthMessage");
    assert_eq!(
        weak[2].key(),
        "invalidPasswordBlacklistedMessage",
        "new realms refuse common passwords"
    );

    let plan = planned(
        &json!({"users": [{"username": "jane", "password": {"value": "correct horse battery"}}]}),
        &snapshot,
        ImportStrategy::Fail,
    )
    .unwrap();
    assert_eq!(outline(&plan.steps), ["create user jane", "set password"]);
}

#[test]
fn passwords_hashed_ahead_are_stored_as_they_are_after_the_policy_checked_them() {
    use crate::transfer::document::{PasswordDocument, PlainPassword, UserDocument};
    use kc_model::{CredentialData, Secret};

    let hash = PasswordHashing {
        memory_kib: 8,
        iterations: 1,
        parallelism: 1,
    }
    .hash("whatever")
    .unwrap();
    let prepared = |value: &str| {
        let written =
            document(&json!({"users": [{"username": "jane", "password": {"value": value}}]}));
        let users = written
            .users
            .iter()
            .cloned()
            .map(|user| UserDocument {
                password: Some(PasswordDocument::Plain(PlainPassword {
                    value: Secret::new(value.to_owned()),
                    temporary: false,
                    hashed: Some(hash.clone()),
                })),
                ..user
            })
            .collect();
        let policy = ImportPolicy {
            strategy: ImportStrategy::Fail,
            pruning: Pruning::Keep,
        };
        plan(
            &RealmDocument { users, ..written },
            &snapshot(),
            policy,
            &Presets::built_in(),
            &ValidatorRegistry::new(),
            &HashVerifiers::built_in(),
            Timestamp::now(),
        )
    };
    let plan = prepared("correct horse battery").unwrap();
    assert_eq!(
        outline(&plan.steps),
        ["create user jane", "create password"]
    );
    assert!(plan.steps.iter().any(|step| matches!(
        step,
        Step::CreateCredential(credential)
            if credential.data == CredentialData::Password(hash.clone())
    )));
    assert!(
        prepared("jane").is_err(),
        "the policy still reads the password"
    );
}

#[test]
fn documents_carry_the_secrets_of_their_clients() {
    let backend = |authentication: Value| {
        json!({"clients": [{"clientId": "backend", "authentication": authentication,
                            "oidc": {"grantTypes": ["client_credentials"]}}]})
    };
    let plain = json!({"method": "client_secret", "secret": SECRET});
    let written = serde_json::to_value(document(&backend(plain.clone()))).unwrap();
    assert_eq!(written["clients"][0]["authentication"]["secret"], SECRET);

    let missing = planned(
        &backend(json!({"method": "client_secret"})),
        &snapshot(),
        ImportStrategy::Fail,
    )
    .unwrap_err();
    assert_eq!(fields(&missing), ["clients[0].authentication"]);
    let unverifiable = planned(
        &backend(json!({"method": "client_secret", "secret": {"hash": "$md5$abc"}})),
        &snapshot(),
        ImportStrategy::Fail,
    )
    .unwrap_err();
    assert_eq!(
        fields(&unverifiable),
        ["clients[0].authentication.secret.hash"]
    );

    let hash = kc_crypto::hash_secret(SECRET);
    let hashed = backend(json!({"method": "client_secret", "secret": {"hash": hash.as_phc()}}));
    let realm = holding(&backend(plain));
    let same = planned(&hashed, &realm, ImportStrategy::Overwrite).unwrap();
    assert_eq!(
        outline(&same.steps),
        Vec::<String>::new(),
        "the stored hash"
    );
    let kept = planned(
        &backend(json!({"method": "client_secret"})),
        &realm,
        ImportStrategy::Overwrite,
    )
    .unwrap();
    assert_eq!(
        outline(&kept.steps),
        Vec::<String>::new(),
        "the secret stays"
    );
    let other = kc_crypto::hash_secret("another-secret-of-at-least-thirty-two-chars");
    let rotated = planned(
        &backend(json!({"method": "client_secret", "secret": {"hash": other.as_phc()}})),
        &realm,
        ImportStrategy::Overwrite,
    )
    .unwrap();
    assert_eq!(outline(&rotated.steps), ["update client backend"]);
}

fn entries(entries: &[Entry]) -> Value {
    serde_json::to_value(entries).unwrap()
}

#[test]
fn overwriting_a_realm_with_its_own_document_changes_nothing() {
    let imported = holding(&shop());
    let again = planned(&shop(), &imported, ImportStrategy::Overwrite).unwrap();
    assert_eq!(outline(&again.steps), Vec::<String>::new());
    assert_eq!(again.entries.created, []);
    assert_eq!(again.entries.updated, []);
    assert_eq!(again.entries.unchanged.len(), 9);
    assert_eq!(
        again.entries.unchanged[0],
        Entry::Realm {
            name: "shop".parse().unwrap()
        }
    );
    assert_eq!(
        entries(&again.entries.skipped),
        json!([{"kind": "user", "username": "jane"}])
    );
    assert_eq!(again.realm, imported.realm);
}

#[test]
fn overwriting_replaces_entities_with_their_links() {
    let imported = holding(&shop());
    let changed = json!({
        "realm": {"name": "shop", "displayName": "Shop"},
        "clientScopes": [{"name": "billing", "description": "Invoices"}],
        "roles": [{"name": "admin"}, {"name": "reader"}],
        "clients": [
            {"clientId": "web", "oidc": {"redirectUris": ["https://shop.example.com/cb"]},
             "clientScopes": {"billing": "default"},
             "roles": [{"name": "editor", "composites": {"realm": ["reader"]}}, {"name": "viewer"}],
             "scopeMappings": {"clients": {"web": ["editor"]}},
             "protocolMappers": {"audience": {"mapping": {"type": "client_audience", "client": "backend"}}}},
            {"clientId": "backend",
             "authentication": {"method": "client_secret", "secret": SECRET},
             "oidc": {"grantTypes": ["client_credentials"]},
             "serviceAccountRoles": {"realm": ["reader"]}},
        ],
        "groups": [{"name": "staff", "subGroups": [{"name": "leads"}, {"name": "interns"}]}],
    });
    let plan = planned(&changed, &imported, ImportStrategy::Overwrite).unwrap();
    assert_eq!(
        outline(&plan.steps),
        [
            "update realm shop",
            "create role viewer",
            "update role admin",
            "update scope billing",
            "grant role",
            "revoke role",
            "update group staff",
            "create group interns",
        ]
    );
    assert_eq!(
        entries(&plan.entries.created),
        json!([{"kind": "role", "client": "web", "name": "viewer"},
               {"kind": "group", "path": "/staff/interns"}])
    );
    assert_eq!(
        entries(&plan.entries.updated),
        json!([{"kind": "realm", "name": "shop"},
               {"kind": "client_scope", "name": "billing"},
               {"kind": "role", "name": "admin"},
               {"kind": "client", "clientId": "backend"},
               {"kind": "group", "path": "/staff"}])
    );
    let after = stored(imported, &plan.steps);
    assert_eq!(after.realm.display_name.as_deref(), Some("Shop"));
    assert_eq!(after.scopes["billing"].scope_mappings(), &BTreeSet::new());
    let reader = after.roles[&(None, "reader".parse().unwrap())].id;
    assert_eq!(
        after.service_accounts.values().next().unwrap().roles,
        BTreeSet::from([reader])
    );
    assert_eq!(
        planned(&changed, &after, ImportStrategy::Overwrite)
            .unwrap()
            .steps,
        []
    );
}

#[test]
fn pruning_deletes_only_what_imports_created() {
    let before = json!({
        "clientScopes": [{"name": "billing"}],
        "roles": [{"name": "admin"}, {"name": "reader"}],
        "clients": [{"clientId": "web", "roles": [{"name": "editor"}, {"name": "viewer"}],
                     "oidc": {"redirectUris": ["https://shop.example.com/cb"]}},
                    {"clientId": "legacy", "roles": [{"name": "old"}],
                     "oidc": {"redirectUris": ["https://shop.example.com/cb"]}}],
        "groups": [{"name": "staff", "subGroups": [{"name": "leads"}]}, {"name": "sales",
                    "subGroups": [{"name": "east"}]}],
    });
    let imported = holding(&before);
    let realm = imported.realm.context();
    let leads = imported.groups[&vec!["staff".parse().unwrap(), "leads".parse().unwrap()]].id;
    let by_admin = stored(
        imported,
        &[
            Step::CreateRole(Role::new(
                RoleId::generate(),
                realm,
                RoleContainer::Realm,
                "manual".parse().unwrap(),
            )),
            Step::CreateGroup(Group {
                parent_id: Some(leads),
                ..Group::new(GroupId::generate(), realm, "manual".parse().unwrap())
            }),
        ],
    );
    let after = json!({
        "roles": [{"name": "reader"}],
        "clients": [{"clientId": "web", "roles": [{"name": "editor"}],
                     "oidc": {"redirectUris": ["https://shop.example.com/cb"]}}],
    });
    let plan = pruned(&after, &by_admin, ImportStrategy::Overwrite);
    assert_eq!(
        entries(&plan.entries.deleted),
        json!([{"kind": "client_scope", "name": "billing"},
               {"kind": "role", "name": "admin"},
               {"kind": "role", "client": "web", "name": "viewer"},
               {"kind": "client", "clientId": "legacy"},
               {"kind": "group", "path": "/sales"},
               {"kind": "group", "path": "/sales/east"}])
    );
    assert_eq!(
        outline(&plan.steps),
        [
            "delete group",
            "delete client",
            "delete role",
            "delete role",
            "delete scope"
        ]
    );
    let left = stored(by_admin.clone(), &plan.steps);
    let names = |path: &[&str]| -> GroupPath { path.iter().map(|n| n.parse().unwrap()).collect() };
    assert!(
        left.groups
            .contains_key(&names(&["staff", "leads", "manual"]))
    );
    assert!(left.roles.contains_key(&(None, "manual".parse().unwrap())));
    assert!(!left.groups.contains_key(&names(&["sales"])));

    let skipping = pruned(&after, &by_admin, ImportStrategy::Skip);
    assert!(
        !skipping.entries.deleted.contains(&Entry::Role {
            client: Some("web".parse().unwrap()),
            name: "viewer".parse().unwrap()
        }),
        "a skipped client keeps its roles"
    );
    assert_eq!(
        planned(&after, &by_admin, ImportStrategy::Overwrite)
            .unwrap()
            .entries
            .deleted,
        [],
        "nothing is deleted without pruning"
    );
}

#[test]
fn references_to_deleted_entities_are_refused() {
    let before = json!({"roles": [{"name": "admin"}, {"name": "reader"}]});
    let imported = holding(&before);
    let policy = ImportPolicy {
        strategy: ImportStrategy::Overwrite,
        pruning: Pruning::DeleteImported,
    };
    let errors = plan(
        &document(&json!({"roles": [{"name": "reader", "composites": {"realm": ["admin"]}}]})),
        &imported,
        policy,
        &Presets::built_in(),
        &ValidatorRegistry::new(),
        &HashVerifiers::built_in(),
        Timestamp::now(),
    )
    .unwrap_err();
    assert_eq!(fields(&errors), ["roles[0].composites"]);
}

/// `shop` with policies over its user and groups, and permissions they select admins for.
fn governed() -> Value {
    let mut governed = shop();
    governed["policies"] = json!([
        {"name": "auditors", "rule": {"users": ["jane"]}},
        {"name": "both", "rule": {"aggregate": {"policies": ["auditors", "staff-members"]}}},
        {"name": "staff-members", "rule": {"groups": {"/staff": "subtree"}}},
    ]);
    governed["permissions"] = json!([
        {"name": "audit-staff",
         "grant": {"groups": {"targets": {"subtrees": ["/staff"]}, "access": ["view_members"]}},
         "policies": ["both"]},
        {"name": "web-roles",
         "grant": {"roles": {"targets": {"only": [{"client": "web", "name": "editor"}]},
                             "access": ["map_role"]}},
         "policies": ["auditors"]},
    ]);
    governed
}

#[test]
fn policies_and_permissions_come_last_and_aggregates_are_linked_once_their_members_exist() {
    let plan = planned(&governed(), &snapshot(), ImportStrategy::Fail).unwrap();
    let outline = outline(&plan.steps);
    assert_eq!(
        outline[outline.len() - 6..],
        [
            "create policy auditors",
            "create policy both",
            "create policy staff-members",
            "update policy both",
            "create permission audit-staff",
            "create permission web-roles",
        ]
    );
    let created: BTreeMap<String, Policy> = plan
        .steps
        .iter()
        .filter_map(|step| match step {
            Step::CreatePolicy(policy) | Step::UpdatePolicy(policy) => {
                Some((policy.name.to_string(), policy.clone()))
            }
            _ => None,
        })
        .collect();
    assert_eq!(
        created["both"].rule,
        PolicyRule::Aggregate {
            policies: BTreeSet::from([created["auditors"].id, created["staff-members"].id]),
            strategy: DecisionStrategy::default(),
        }
    );
    let jane = plan
        .steps
        .iter()
        .find_map(|step| match step {
            Step::CreateUser(user) if user.username.as_str() == "jane" => Some(user.id),
            _ => None,
        })
        .unwrap();
    assert_eq!(
        created["auditors"].rule,
        PolicyRule::Users(BTreeSet::from([jane]))
    );
}

#[test]
fn policies_and_permissions_name_only_what_exists() {
    let mut document = shop();
    document["policies"] = json!([{"name": "ghosts", "rule": {"users": ["nobody"]}}]);
    document["permissions"] = json!([
        {"name": "elsewhere",
         "grant": {"organizations": {"targets": {"only": ["acme"]}, "access": ["view"]}},
         "policies": ["missing"]},
    ]);
    let errors = planned(&document, &snapshot(), ImportStrategy::Fail).unwrap_err();
    assert_eq!(
        fields(&errors),
        [
            "policies[0].rule.users",
            "permissions[0].grant.organizations.targets",
            "permissions[0].policies",
        ]
    );
}

#[test]
fn aggregates_must_not_contain_themselves() {
    let mut document = shop();
    document["policies"] = json!([
        {"name": "first", "rule": {"aggregate": {"policies": ["second"]}}},
        {"name": "second", "rule": {"aggregate": {"policies": ["first"]}}},
    ]);
    let errors = planned(&document, &snapshot(), ImportStrategy::Fail).unwrap_err();
    assert_eq!(fields(&errors), ["policies"]);
}

#[test]
fn pruning_deletes_permissions_then_aggregates_then_their_members() {
    let held = holding(&governed());
    let plan = pruned(&shop(), &held, ImportStrategy::Overwrite);
    let deletions: Vec<Step> = plan
        .steps
        .iter()
        .filter(|step| matches!(step, Step::DeletePermission(_) | Step::DeletePolicy(..)))
        .cloned()
        .collect();
    let policy = |name: &str| held.policies[&name.parse::<PolicyName>().unwrap()].id;
    let position = |id| {
        deletions
            .iter()
            .position(|step| *step == Step::DeletePolicy(PolicyOwner::Realm, id))
            .unwrap()
    };
    assert!(matches!(
        deletions.as_slice(),
        [Step::DeletePermission(_), Step::DeletePermission(_), ..]
    ));
    assert!(position(policy("both")) < position(policy("auditors")));
    assert!(position(policy("both")) < position(policy("staff-members")));
    assert_eq!(deletions.len(), 5);
}

fn brokered() -> Value {
    let mut document = shop();
    document["localization"] = json!({"de": {"login-title": "Anmelden"}});
    document["identityProviders"] = json!([{
        "alias": "corp",
        "firstBrokerLoginFlow": "browser",
        "config": {"type": "oidc", "issuer": "https://idp.example", "clientId": "shop",
                   "clientAuthentication": {"method": "client_secret_basic", "secret": "upstream"}},
        "mappers": {
            "readers": {"mapping": {"type": "hardcoded_role", "role": {"name": "reader"}}},
            "department": {"mapping": {"type": "claim_to_attribute", "claim": "department",
                                       "attribute": "department"},
                           "syncMode": "force"},
        },
    }]);
    document
}

fn provider_steps(steps: &[Step]) -> Vec<String> {
    outline(steps)
        .into_iter()
        .filter(|step| step.contains("identity provider") || step.contains("idp mapper"))
        .collect()
}

#[test]
fn identity_providers_come_with_their_mappers_once_their_roles_exist() {
    let snapshot = snapshot();
    let plan = planned(&brokered(), &snapshot, ImportStrategy::Fail).unwrap();
    let steps = outline(&plan.steps);
    let position = |wanted: &str| steps.iter().position(|step| step == wanted).unwrap();
    assert_eq!(steps[0], "put texts de");
    assert!(position("create role reader") < position("create idp mapper readers"));
    assert_eq!(
        provider_steps(&plan.steps),
        [
            "create identity provider corp",
            "create idp mapper department",
            "create idp mapper readers",
        ]
    );
    let held = stored(snapshot.clone(), &plan.steps);
    let corp = &held.identity_providers["corp"];
    assert_eq!(
        corp.first_broker_login_flow,
        Some(snapshot.flows[flow::BROWSER])
    );
    assert!(matches!(
        &corp.config,
        IdentityProviderConfig::Oidc(oidc) if matches!(
            &oidc.client_authentication,
            ProviderClientAuthentication::ClientSecretBasic { secret } if secret.expose() == "upstream"
        )
    ));
    let readers = &held.idp_mappers[&corp.alias]["readers"];
    let reader = held.roles[&(None, "reader".parse::<RoleName>().unwrap())].id;
    assert_eq!(
        readers.mapping,
        IdpMapping::HardcodedRole(IdpHardcodedRole { role: reader })
    );
    assert_eq!(held.localization["de"].texts["login-title"], "Anmelden");
    assert_eq!(
        entries(&plan.entries.created)[0],
        json!({"kind": "localization", "locale": "de"})
    );
}

#[test]
fn providers_name_only_flows_and_roles_that_exist_and_new_ones_need_their_secret() {
    let mut document = brokered();
    document["identityProviders"][0]["postBrokerLoginFlow"] = json!("nowhere");
    document["identityProviders"][0]["mappers"]["readers"]["mapping"]["role"] =
        json!({"name": "ghost"});
    document["identityProviders"][0]["config"]["clientAuthentication"] =
        json!({"method": "client_secret_post"});
    document["localization"]["de"]["login-title"] = json!("x".repeat(10_001));
    let errors = planned(&document, &snapshot(), ImportStrategy::Fail).unwrap_err();
    assert_eq!(
        fields(&errors),
        [
            "localization.de.login-title",
            "identityProviders[0].postBrokerLoginFlow",
            "identityProviders[0].mappers.readers.mapping.role",
        ]
    );
    document["identityProviders"][0]["postBrokerLoginFlow"] = json!(null);
    document["identityProviders"][0]["mappers"]["readers"]["mapping"]["role"] =
        json!({"name": "reader"});
    document["localization"]["de"]["login-title"] = json!("Anmelden");
    let errors = planned(&document, &snapshot(), ImportStrategy::Fail).unwrap_err();
    assert_eq!(
        fields(&errors),
        ["identityProviders[0].config.clientAuthentication.secret"]
    );
}

#[test]
fn idp_mappers_join_groups_named_by_path() {
    let snapshot = snapshot();
    let mut document = brokered();
    document["identityProviders"][0]["mappers"]["leads"] =
        json!({"mapping": {"type": "hardcoded_group", "group": "/staff/leads"}});
    let plan = planned(&document, &snapshot, ImportStrategy::Fail).unwrap();
    let held = stored(snapshot.clone(), &plan.steps);
    let path: GroupPath = vec!["staff".parse().unwrap(), "leads".parse().unwrap()];
    let leads = held.groups[&path].id;
    let corp = &held.identity_providers["corp"];
    assert_eq!(
        held.idp_mappers[&corp.alias]["leads"].mapping,
        IdpMapping::HardcodedGroup(IdpHardcodedGroup { group: leads })
    );

    document["identityProviders"][0]["mappers"]["leads"]["mapping"]["group"] = json!("/ghost");
    let errors = planned(&document, &snapshot, ImportStrategy::Fail).unwrap_err();
    assert_eq!(
        fields(&errors),
        ["identityProviders[0].mappers.leads.mapping.group"]
    );
}

#[test]
fn overwriting_a_provider_converges_its_mappers_and_keeps_its_secret() {
    let held = holding(&brokered());
    let again = planned(&brokered(), &held, ImportStrategy::Overwrite).unwrap();
    assert_eq!(outline(&again.steps), Vec::<String>::new());

    let mut document = brokered();
    document["identityProviders"][0]["config"]["clientAuthentication"] =
        json!({"method": "client_secret_basic"});
    document["identityProviders"][0]["mappers"] = json!({
        "readers": {"mapping": {"type": "hardcoded_role", "role": {"name": "admin"}}},
        "staff": {"mapping": {"type": "hardcoded_attribute", "attribute": "staff", "value": "yes"}},
    });
    let plan = planned(&document, &held, ImportStrategy::Overwrite).unwrap();
    assert_eq!(
        provider_steps(&plan.steps),
        [
            "delete idp mapper",
            "update idp mapper readers",
            "create idp mapper staff",
        ]
    );
    assert!(
        entries(&plan.entries.updated)
            .as_array()
            .unwrap()
            .contains(&json!({"kind": "identity_provider", "alias": "corp"}))
    );
    let mapper = |snapshot: &Snapshot| snapshot.idp_mappers["corp"]["readers"].id;
    assert_eq!(mapper(&stored(held.clone(), &plan.steps)), mapper(&held));

    let skipped = planned(&brokered(), &held, ImportStrategy::Skip).unwrap();
    assert_eq!(provider_steps(&skipped.steps), Vec::<String>::new());
    let refused = planned(&brokered(), &held, ImportStrategy::Fail).unwrap_err();
    assert!(fields(&refused).contains(&"identityProviders[0].alias".to_owned()));
    assert!(fields(&refused).contains(&"localization.de".to_owned()));
}

#[test]
fn pruning_deletes_imported_providers_but_keeps_texts() {
    let held = holding(&brokered());
    let plan = pruned(&shop(), &held, ImportStrategy::Overwrite);
    assert!(
        entries(&plan.entries.deleted)
            .as_array()
            .unwrap()
            .contains(&json!({"kind": "identity_provider", "alias": "corp"}))
    );
    assert_eq!(provider_steps(&plan.steps), ["delete identity provider"]);
    assert!(
        !outline(&plan.steps)
            .iter()
            .any(|step| step.contains("texts"))
    );
}

#[test]
fn users_link_their_accounts_once_the_providers_exist_and_keep_their_consents() {
    let mut document = brokered();
    document["users"][0]["federatedIdentities"] = json!({"corp": {"userId": "jane-at-corp"}});
    document["users"][0]["consents"] = json!({"web": ["billing"]});
    let empty = snapshot();
    let plan = planned(&document, &empty, ImportStrategy::Fail).unwrap();
    let steps = outline(&plan.steps);
    let position = |wanted: &str| steps.iter().position(|step| step == wanted).unwrap();
    assert!(position("create identity provider corp") < position("link corp"));
    assert!(position("create user jane") < position("grant consent"));
    let link = plan
        .steps
        .iter()
        .find_map(|step| match step {
            Step::LinkIdentity(link) => Some(link.clone()),
            _ => None,
        })
        .unwrap();
    assert_eq!(link.subject, "jane-at-corp");
    let consent = plan
        .steps
        .iter()
        .find_map(|step| match step {
            Step::GrantConsent(consent) => Some(consent.clone()),
            _ => None,
        })
        .unwrap();
    let held = stored(empty, &plan.steps);
    assert_eq!(consent.user_id, link.user_id);
    assert_eq!(consent.client_id, held.clients["web"].id);
    assert_eq!(consent.scopes, BTreeSet::from([held.scopes["billing"].id]));

    document["users"][0]["federatedIdentities"] =
        json!({"corp": {"userId": " "}, "elsewhere": {"userId": "x"}});
    document["users"][0]["consents"] = json!({"web": ["missing"], "nowhere": []});
    let errors = planned(&document, &snapshot(), ImportStrategy::Fail).unwrap_err();
    assert_eq!(
        fields(&errors),
        [
            "users[0].federatedIdentities.corp.userId",
            "users[0].federatedIdentities.elsewhere",
            "users[0].consents.nowhere",
            "users[0].consents.web",
        ]
    );
}

const ACME: &str = "acme";
const ACME_DOMAIN: &str = "acme.example";
const CORP: &str = "corp";
const STAFF: &str = "staff";
const LEADS: &str = "leads";
const LEADS_PATH: &str = "/staff/leads";

/// A realm with organizations on.
fn organized() -> Snapshot {
    let snapshot = snapshot();
    Snapshot {
        realm: Realm {
            organizations_enabled: true,
            ..snapshot.realm.clone()
        },
        ..snapshot
    }
}

/// The brokered shop with the organization Acme signing in through `corp`, and jane a managed
/// member administering it, in its group `/staff/leads`.
fn with_organization() -> Value {
    let mut document = brokered();
    document["realm"] = json!({"name": "shop", "organizationsEnabled": true});
    document["organizations"] = json!([{
        "alias": ACME,
        "name": "Acme",
        "domains": {ACME_DOMAIN: {"verified": true, "identityProvider": CORP, "autoRedirect": true}},
        "identityProviders": {CORP: {"autoMembership": true, "membershipType": "managed"}},
        "groups": [{"name": STAFF, "roles": {"realm": ["reader"]}, "subGroups": [{"name": LEADS}]}],
    }]);
    document["users"][0]["organizations"] =
        json!({ACME: {"membershipType": "managed", "admin": "manage", "groups": [LEADS_PATH]}});
    document
}

fn staff_leads() -> GroupPath {
    vec![STAFF.parse().unwrap(), LEADS.parse().unwrap()]
}

#[test]
fn organizations_follow_their_providers_and_precede_their_members() {
    let snapshot = organized();
    let plan = planned(&with_organization(), &snapshot, ImportStrategy::Fail).unwrap();
    let steps = outline(&plan.steps);
    let position = |wanted: &str| steps.iter().position(|step| step == wanted).unwrap();
    assert!(position("create identity provider corp") < position("create organization acme"));
    assert!(position("create organization acme") < position("create user jane"));
    assert!(position("join organization") < steps.iter().rposition(|s| s == "join group").unwrap());

    let held = stored(snapshot, &plan.steps);
    let acme = &held.organizations[ACME];
    let corp = held.identity_providers[CORP].id;
    assert_eq!(
        acme.id,
        ids::organization(held.realm.id, &ACME.parse().unwrap())
    );
    assert_eq!(
        acme.domains[&ACME_DOMAIN.parse::<kc_model::DomainName>().unwrap()].identity_provider,
        Some(corp)
    );
    assert_eq!(
        acme.identity_providers[&corp].membership_type,
        kc_model::MembershipType::Managed
    );
    let staff_path: GroupPath = vec![STAFF.parse().unwrap()];
    let groups = &held.organization_groups[ACME];
    let reader = held.roles[&(None, "reader".parse::<RoleName>().unwrap())].id;
    assert_eq!(groups[&staff_path].role_mappings, BTreeSet::from([reader]));
    assert_eq!(groups[&staff_path].organization_id, Some(acme.id));
    let leads = groups[&staff_leads()].id;
    assert_ne!(leads, held.groups[&staff_leads()].id);

    let member = plan
        .steps
        .iter()
        .find_map(|step| match step {
            Step::JoinOrganization(member) => Some(member.clone()),
            _ => None,
        })
        .unwrap();
    assert_eq!(member.organization_id, acme.id);
    assert_eq!(member.membership_type, kc_model::MembershipType::Managed);
    assert_eq!(member.admin, Some(kc_model::OrganizationAdmin::Manage));
    let joined: BTreeSet<GroupId> = plan
        .steps
        .iter()
        .filter_map(|step| match step {
            Step::JoinGroup { group, .. } => Some(*group),
            _ => None,
        })
        .collect();
    assert!(joined.contains(&leads));
    let created = entries(&plan.entries.created);
    for entry in [
        json!({"kind": "organization", "alias": ACME}),
        json!({"kind": "organization_group", "organization": ACME, "path": LEADS_PATH}),
    ] {
        assert!(created.as_array().unwrap().contains(&entry), "{entry}");
    }
}

#[test]
fn organizations_name_only_what_exists_and_domains_nobody_else_has() {
    let mut document = with_organization();
    document["organizations"][0]["identityProviders"]["ghost"] = json!({});
    document["organizations"][0]["domains"]["acme.test"] = json!({"identityProvider": "nowhere"});
    document["users"][0]["organizations"]["globex"] = json!({});
    document["users"][0]["organizations"][ACME]["groups"] = json!(["/ghost"]);
    let errors = planned(&document, &organized(), ImportStrategy::Fail).unwrap_err();
    assert_eq!(
        fields(&errors),
        [
            "users[0].organizations.acme.groups",
            "users[0].organizations.globex",
            "organizations[0].identityProviders.ghost",
            "organizations[0].domains.acme.test.identityProvider",
        ]
    );

    let globex = json!({"alias": "globex", "name": "Globex", "domains": {ACME_DOMAIN: {}}});
    let mut document = with_organization();
    document["organizations"]
        .as_array_mut()
        .unwrap()
        .push(globex.clone());
    let errors = planned(&document, &organized(), ImportStrategy::Fail).unwrap_err();
    assert_eq!(fields(&errors), ["organizations[1].domains.acme.example"]);

    let holding_globex = planned(
        &json!({"realm": {"name": "shop", "organizationsEnabled": true}, "organizations": [globex]}),
        &organized(),
        ImportStrategy::Fail,
    )
    .unwrap();
    let held = stored(organized(), &holding_globex.steps);
    let errors = planned(&with_organization(), &held, ImportStrategy::Fail).unwrap_err();
    assert_eq!(fields(&errors), ["organizations[0].domains.acme.example"]);

    let mut unlinked = with_organization();
    unlinked["organizations"][0]["identityProviders"] = json!({});
    let errors = planned(&unlinked, &organized(), ImportStrategy::Fail).unwrap_err();
    assert_eq!(
        fields(&errors),
        ["organizations[0].domains.acme.example.identityProvider"]
    );

    let errors = planned(&with_organization(), &snapshot(), ImportStrategy::Fail).unwrap_err();
    assert_eq!(fields(&errors), ["organizations[0]"]);
}

#[test]
fn organizations_the_realm_holds_are_skipped_or_overwritten_with_their_groups() {
    let snapshot = organized();
    let first = planned(&with_organization(), &snapshot, ImportStrategy::Fail).unwrap();
    let held = stored(snapshot, &first.steps);

    let again = planned(&with_organization(), &held, ImportStrategy::Overwrite).unwrap();
    assert_eq!(outline(&again.steps), Vec::<String>::new());

    let mut renamed = with_organization();
    renamed["organizations"][0]["name"] = json!("Acme Corp");
    renamed["organizations"][0]["groups"][0]["subGroups"] = json!([{"name": "interns"}]);
    let skipped = planned(&renamed, &held, ImportStrategy::Skip).unwrap();
    assert!(
        outline(&skipped.steps)
            .iter()
            .all(|step| !step.contains("organization") && step != "create group interns")
    );
    assert!(
        entries(&skipped.entries.skipped)
            .as_array()
            .unwrap()
            .contains(&json!({"kind": "organization", "alias": ACME}))
    );

    let overwritten = planned(&renamed, &held, ImportStrategy::Overwrite).unwrap();
    let steps = outline(&overwritten.steps);
    assert!(steps.contains(&"update organization acme".to_owned()));
    assert!(steps.contains(&"create group interns".to_owned()));
    let after = stored(held.clone(), &overwritten.steps);
    assert_eq!(after.organizations[ACME].id, held.organizations[ACME].id);
    assert_eq!(after.organizations[ACME].name, "Acme Corp");
    assert!(after.organization_groups[ACME].contains_key(&staff_leads()));
}
