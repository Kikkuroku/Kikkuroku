use kc_model::{ClientIdentifier, Group, Role};

use super::entities::{PlannedPassword, PlannedServiceAccount, PlannedUser};
use super::organizations::PlannedOrganization;
use super::providers::PlannedProvider;
use super::selection::Built;
use super::written::{Outcome, Written};
use super::{Entry, Step, display_path};

impl Built {
    /// Each imported entity with what the import does with it.
    pub(super) fn outcomes(&self) -> Vec<(Outcome, Entry)> {
        let role = |client: Option<&ClientIdentifier>, written: &Written<Role>| {
            let entry = Entry::Role {
                client: client.cloned(),
                name: written.complete.name.clone(),
            };
            (written.outcome(), entry)
        };
        self.texts
            .iter()
            .map(|written| {
                let entry = Entry::Localization {
                    locale: written.complete.locale.clone(),
                };
                (written.outcome(), entry)
            })
            .chain(self.scopes.iter().map(|written| {
                let entry = Entry::ClientScope {
                    name: written.complete.name.clone(),
                };
                (written.outcome(), entry)
            }))
            .chain(self.roles.iter().map(|written| role(None, written)))
            .chain(self.clients.iter().flat_map(|planned| {
                let client_id = &planned.client.complete.client_id;
                let entry = Entry::Client {
                    client_id: client_id.clone(),
                };
                [(planned.outcome(), entry)].into_iter().chain(
                    planned
                        .roles
                        .iter()
                        .map(move |written| role(Some(client_id), written)),
                )
            }))
            .chain(self.groups.iter().map(|planned| {
                let entry = Entry::Group {
                    path: display_path(&planned.path),
                };
                (planned.group.outcome(), entry)
            }))
            .chain(self.users.iter().map(|planned| {
                let entry = Entry::User {
                    username: planned.user.username.clone(),
                };
                (Outcome::Created, entry)
            }))
            .chain(self.identity_providers.iter().map(|planned| {
                let entry = Entry::IdentityProvider {
                    alias: planned.provider.complete.alias.clone(),
                };
                (planned.outcome(), entry)
            }))
            .chain(self.organizations.iter().flat_map(|planned| {
                let alias = &planned.organization.complete.alias;
                let entry = Entry::Organization {
                    alias: alias.clone(),
                };
                [(planned.outcome(), entry)]
                    .into_iter()
                    .chain(planned.groups.iter().map(move |group| {
                        let entry = Entry::OrganizationGroup {
                            organization: alias.clone(),
                            path: display_path(&group.path),
                        };
                        (group.group.outcome(), entry)
                    }))
            }))
            .chain(self.policies.iter().map(|written| {
                let entry = Entry::Policy {
                    name: written.complete.name.clone(),
                };
                (written.outcome(), entry)
            }))
            .chain(self.permissions.iter().map(|written| {
                let entry = Entry::Permission {
                    name: written.complete.name.clone(),
                };
                (written.outcome(), entry)
            }))
            .collect()
    }

    /// The changes in dependency order: texts, then entities before what refers to them, roles
    /// before their composites and the scope mappings and mappers naming them, groups parents
    /// first, identity providers before the organizations and users linked with them,
    /// organizations before their members, policies and permissions last, aggregates linked once
    /// every policy exists.
    pub(super) fn steps(self) -> Vec<Step> {
        let creations = self.creations();
        let links = self.links();
        let Self {
            clients,
            groups,
            users,
            texts,
            identity_providers,
            organizations,
            policies,
            permissions,
            ..
        } = self;
        let authorization = clients
            .iter()
            .flat_map(|planned| planned.authorization.steps());
        let texts = texts
            .iter()
            .filter_map(|written| written.creation().or_else(|| written.update()))
            .map(Step::PutTexts);
        let providers = identity_providers.iter().flat_map(PlannedProvider::steps);
        let organizations = organizations.iter().flat_map(PlannedOrganization::steps);
        let new_policies = policies
            .iter()
            .filter_map(Written::creation)
            .map(Step::CreatePolicy);
        let linked_policies = policies
            .iter()
            .filter_map(Written::update)
            .map(Step::UpdatePolicy);
        let permissions = permissions.iter().flat_map(|written| {
            written
                .creation()
                .map(Step::CreatePermission)
                .into_iter()
                .chain(written.update().map(Step::UpdatePermission))
        });
        texts
            .chain(creations)
            .chain(links)
            .chain(
                groups
                    .iter()
                    .flat_map(|planned| group_steps(&planned.group)),
            )
            .chain(providers)
            .chain(organizations)
            .chain(users.into_iter().flat_map(user_steps))
            .chain(new_policies)
            .chain(linked_policies)
            .chain(permissions)
            .chain(authorization)
            .collect()
    }

    /// New scopes, roles and clients with their new roles, without links.
    fn creations(&self) -> Vec<Step> {
        self.scopes
            .iter()
            .filter_map(Written::creation)
            .map(Step::CreateClientScope)
            .chain(
                self.roles
                    .iter()
                    .filter_map(Written::creation)
                    .map(Step::CreateRole),
            )
            .chain(
                self.clients
                    .iter()
                    .filter_map(|planned| planned.client.creation())
                    .map(Step::CreateClient),
            )
            .chain(
                self.client_roles()
                    .filter_map(Written::creation)
                    .map(Step::CreateRole),
            )
            .collect()
    }

    /// Once every role exists: composites, scope mappings and overwritten entities, then the
    /// clients' service accounts with their roles.
    fn links(&self) -> Vec<Step> {
        let roles = self
            .roles
            .iter()
            .chain(self.client_roles())
            .filter_map(Written::update)
            .map(Step::UpdateRole);
        let scopes = self
            .scopes
            .iter()
            .filter_map(Written::update)
            .map(Step::UpdateClientScope);
        let clients = self
            .clients
            .iter()
            .filter_map(|planned| planned.client.update())
            .map(Step::UpdateClient);
        let accounts = self
            .clients
            .iter()
            .filter_map(|planned| planned.service_account.as_ref())
            .flat_map(PlannedServiceAccount::steps);
        roles.chain(scopes).chain(clients).chain(accounts).collect()
    }

    fn client_roles(&self) -> impl Iterator<Item = &Written<Role>> {
        self.clients.iter().flat_map(|client| &client.roles)
    }
}

impl PlannedServiceAccount {
    fn steps(&self) -> Vec<Step> {
        match self {
            Self::New { user, roles } => [Step::CreateUser(user.as_ref().clone())]
                .into_iter()
                .chain(roles.iter().map(|role| Step::GrantRole {
                    user: user.id,
                    role: *role,
                }))
                .collect(),
            Self::Held {
                user,
                grants,
                revokes,
            } => grants
                .iter()
                .map(|role| Step::GrantRole {
                    user: *user,
                    role: *role,
                })
                .chain(revokes.iter().map(|role| Step::RevokeRole {
                    user: *user,
                    role: *role,
                }))
                .collect(),
        }
    }
}

pub(super) fn group_steps(group: &Written<Group>) -> impl Iterator<Item = Step> + use<> {
    group
        .creation()
        .map(Step::CreateGroup)
        .into_iter()
        .chain(group.update().map(Step::UpdateGroup))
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
        .chain(planned.memberships.into_iter().map(Step::JoinOrganization))
        .chain(
            planned
                .groups
                .into_iter()
                .map(move |group| Step::JoinGroup { user, group }),
        )
        .chain(planned.links.into_iter().map(Step::LinkIdentity))
        .chain(planned.consents.into_iter().map(Step::GrantConsent))
}
