use kc_model::{ClientIdentifier, Role, ScopeContainer};

use super::entities::{
    PlannedClient, PlannedGroup, PlannedPassword, PlannedRole, PlannedScope, PlannedUser,
};
use super::{Entry, Step, display_path};

/// Every new entity of an import, built and checked.
pub(super) struct Planned {
    pub(super) scopes: Vec<PlannedScope>,
    pub(super) roles: Vec<PlannedRole>,
    pub(super) clients: Vec<PlannedClient>,
    pub(super) groups: Vec<PlannedGroup>,
    pub(super) users: Vec<PlannedUser>,
}

impl Planned {
    pub(super) fn created(&self) -> Vec<Entry> {
        let role = |client: Option<&ClientIdentifier>, planned: &PlannedRole| Entry::Role {
            client: client.cloned(),
            name: planned.role.name.clone(),
        };
        self.scopes
            .iter()
            .map(|planned| Entry::ClientScope {
                name: planned.scope.name.clone(),
            })
            .chain(self.roles.iter().map(|planned| role(None, planned)))
            .chain(self.clients.iter().flat_map(|planned| {
                let client_id = &planned.client.client_id;
                [Entry::Client {
                    client_id: client_id.clone(),
                }]
                .into_iter()
                .chain(
                    planned
                        .roles
                        .iter()
                        .map(move |planned| role(Some(client_id), planned)),
                )
            }))
            .chain(self.groups.iter().map(|planned| Entry::Group {
                path: display_path(&planned.path),
            }))
            .chain(self.users.iter().map(|planned| Entry::User {
                username: planned.user.username.clone(),
            }))
            .collect()
    }

    /// The changes in dependency order: entities before what refers to them, roles before
    /// their composites and the scope mappings naming them, groups parents first.
    pub(super) fn steps(self) -> Vec<Step> {
        let creations = self.creations();
        let links = self.links();
        let Self { groups, users, .. } = self;
        creations
            .into_iter()
            .chain(links)
            .chain(
                groups
                    .into_iter()
                    .map(|planned| Step::CreateGroup(planned.group)),
            )
            .chain(users.into_iter().flat_map(user_steps))
            .collect()
    }

    /// Scopes, roles and clients with their roles and service accounts.
    fn creations(&self) -> Vec<Step> {
        self.scopes
            .iter()
            .map(|planned| Step::CreateClientScope(planned.scope.clone()))
            .chain(
                self.roles
                    .iter()
                    .map(|planned| Step::CreateRole(planned.role.clone())),
            )
            .chain(
                self.clients
                    .iter()
                    .map(|planned| Step::CreateClient(planned.client.clone())),
            )
            .chain(
                self.client_roles()
                    .map(|planned| Step::CreateRole(planned.role.clone())),
            )
            .chain(self.clients.iter().filter_map(|planned| {
                planned
                    .service_account
                    .as_ref()
                    .map(|account| Step::CreateUser(account.user.clone()))
            }))
            .collect()
    }

    /// Composites, scope mappings and the service accounts' roles, once every role exists.
    fn links(&self) -> Vec<Step> {
        let composites = self
            .roles
            .iter()
            .chain(self.client_roles())
            .filter(|planned| !planned.composites.is_empty())
            .map(|planned| {
                Step::UpdateRole(Role {
                    composites: planned.composites.clone(),
                    ..planned.role.clone()
                })
            });
        let scope_mappings = self
            .scopes
            .iter()
            .filter(|planned| !planned.scope_mappings.is_empty())
            .map(|planned| {
                Step::UpdateClientScope(
                    planned
                        .scope
                        .clone()
                        .with_scope_mappings(planned.scope_mappings.clone()),
                )
            });
        let client_scope_mappings = self
            .clients
            .iter()
            .filter(|planned| !planned.scope_mappings.is_empty())
            .map(|planned| {
                Step::UpdateClient(
                    planned
                        .client
                        .clone()
                        .with_scope_mappings(planned.scope_mappings.clone()),
                )
            });
        let service_account_roles = self
            .clients
            .iter()
            .filter_map(|planned| planned.service_account.as_ref())
            .flat_map(|account| {
                account.roles.iter().map(|role| Step::GrantRole {
                    user: account.user.id,
                    role: *role,
                })
            });
        composites
            .chain(scope_mappings)
            .chain(client_scope_mappings)
            .chain(service_account_roles)
            .collect()
    }

    fn client_roles(&self) -> impl Iterator<Item = &PlannedRole> {
        self.clients.iter().flat_map(|client| &client.roles)
    }
}

fn user_steps(planned: PlannedUser) -> impl Iterator<Item = Step> {
    let user = planned.user.id;
    let password = planned.password.map(|password| match password {
        PlannedPassword::Hashed(credential) => Step::CreateCredential(credential),
        PlannedPassword::Plain(password) => Step::SetPassword {
            user: planned.user.clone(),
            password,
        },
    });
    [Step::CreateUser(planned.user)]
        .into_iter()
        .chain(password)
        .chain(
            planned
                .roles
                .into_iter()
                .map(move |role| Step::GrantRole { user, role }),
        )
        .chain(
            planned
                .groups
                .into_iter()
                .map(move |group| Step::JoinGroup { user, group }),
        )
}
