use kc_model::RoleContainer;
use kc_model::validation::{Validated, all, both};

use super::super::authz::acyclic;
use super::super::entities::Context;
use super::super::leftovers::Leftovers;
use super::super::organizations::PlannedOrganization;

use super::{Built, Selection};

impl Selection<'_> {
    /// Every imported entity built and checked, or every error.
    pub(in crate::transfer::plan) fn built(
        &self,
        context: &Context<'_>,
        leftovers: &Leftovers,
    ) -> Validated<Built> {
        let scopes = all(self
            .scopes
            .imported
            .iter()
            .map(|(field, scope)| context.scope(field, scope)));
        let roles = all(self.roles.imported.iter().map(|(field, role)| {
            context.role(
                field,
                role,
                &(None, role.name.clone()),
                RoleContainer::Realm,
            )
        }));
        let clients = all(self
            .clients
            .imported
            .iter()
            .zip(&self.client_roles)
            .map(|((field, client), roles)| context.client(field, client, &roles.imported)));
        let groups = all(self
            .groups
            .imported
            .iter()
            .map(|input| context.group(input)));
        let users = all(self
            .users
            .imported
            .iter()
            .map(|(field, user)| context.user(field, user)));
        let policies = all(self
            .policies
            .imported
            .iter()
            .map(|(field, policy)| context.policy(field, policy)))
        .and_then(|policies| acyclic(&policies, context.snapshot, leftovers).map(|()| policies));
        let permissions = all(self
            .permissions
            .imported
            .iter()
            .map(|(field, permission)| context.permission(field, permission)));
        let texts = all(self
            .texts
            .imported
            .iter()
            .map(|(field, locale, texts)| context.texts(field, locale, texts)));
        let identity_providers = all(self
            .identity_providers
            .imported
            .iter()
            .map(|(field, provider)| context.identity_provider(field, provider)));
        let organizations = all(self
            .organizations
            .imported
            .iter()
            .zip(&self.organization_groups)
            .map(|((field, organization), groups)| {
                let groups = all(groups.imported.iter().map(|input| context.group(input)));
                both(context.organization(field, organization), groups).map(
                    |(organization, groups)| PlannedOrganization {
                        organization,
                        groups,
                    },
                )
            }));
        let (
            ((scopes, roles), (clients, (groups, users))),
            ((texts, (identity_providers, organizations)), (policies, permissions)),
        ) = both(
            both(both(scopes, roles), both(clients, both(groups, users))),
            both(
                both(texts, both(identity_providers, organizations)),
                both(policies, permissions),
            ),
        )?;
        Ok(Built {
            scopes,
            roles,
            clients,
            groups,
            users,
            texts,
            identity_providers,
            organizations,
            policies,
            permissions,
        })
    }
}
