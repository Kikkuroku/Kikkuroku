use std::collections::BTreeSet;

use kc_model::validation::{FieldPath, Validated, all, both, within};
use kc_model::{FederatedIdentity, GroupId, OrganizationMember, UserConsent, UserId};

use super::super::ids;
use crate::representation::FederatedIdentityRepresentation;
use crate::transfer::document::{PasswordDocument, UserDocument};
use crate::vocabulary::document as member;

use super::shared::{imported_target, representation};
use super::{Context, PlannedUser};

impl Context<'_> {
    pub(in crate::transfer::plan) fn user(
        &self,
        field: &FieldPath,
        document: &UserDocument,
    ) -> Validated<PlannedUser> {
        let id = ids::user(self.snapshot.realm.id, &document.username);
        let user = representation(document)
            .apply(
                imported_target(&self.snapshot.realm, document, self.now),
                &self.snapshot.realm,
                &self.snapshot.enabled_actions,
                (self.validators, &BTreeSet::new()),
            )
            .map_err(|errors| within(field, errors));
        let password_field = field.at(member::PASSWORD);
        let password = match (&document.password, &user) {
            (None, _) | (Some(PasswordDocument::Plain(_)), Err(_)) => Ok(None),
            (Some(PasswordDocument::Hashed(hashed)), _) => {
                self.hashed_password(&password_field, id, hashed).map(Some)
            }
            (Some(PasswordDocument::Plain(plain)), Ok(user)) => {
                self.plain_password(&password_field, user, plain).map(Some)
            }
        };
        let roles = self.names.roles(&document.roles, &field.at(member::ROLES));
        let groups_field = field.at(member::GROUPS);
        let groups = all(document
            .groups
            .iter()
            .map(|raw| self.names.group_at(raw, &groups_field)));
        let links = self.links(&field.at(member::FEDERATED_IDENTITIES), id, document);
        let consents = self.consents(&field.at(member::CONSENTS), id, document);
        let memberships = self.memberships(&field.at(member::ORGANIZATIONS), id, document);
        let (((user, password), (roles, groups)), ((links, consents), memberships)) = both(
            both(both(user, password), both(roles, groups)),
            both(both(links, consents), memberships),
        )?;
        let organization_groups = memberships
            .iter()
            .flat_map(|(_, groups)| groups.iter().copied());
        Ok(PlannedUser {
            user,
            password,
            roles,
            groups: groups.into_iter().chain(organization_groups).collect(),
            memberships: memberships.into_iter().map(|(member, _)| member).collect(),
            links,
            consents,
        })
    }

    /// The memberships of the user `id`, each with the organization's groups the user joins.
    fn memberships(
        &self,
        field: &FieldPath,
        id: UserId,
        document: &UserDocument,
    ) -> Validated<Vec<(OrganizationMember, BTreeSet<GroupId>)>> {
        all(document.organizations.iter().map(|(alias, membership)| {
            let at = field.at(alias.as_str());
            let groups_at = at.at(member::GROUPS);
            let groups = all(membership
                .groups
                .iter()
                .map(|raw| self.names.organization_group_at(alias, raw, &groups_at)));
            both(self.names.organization(alias, &at), groups).map(|(organization, groups)| {
                let member =
                    OrganizationMember::new(organization, id, membership.membership_type.into())
                        .with_admin(membership.admin.map(Into::into));
                (member, groups.into_iter().collect())
            })
        }))
    }

    /// The links of the user `id` to its accounts at identity providers.
    fn links(
        &self,
        field: &FieldPath,
        id: UserId,
        document: &UserDocument,
    ) -> Validated<Vec<FederatedIdentity>> {
        all(document.federated_identities.iter().map(|(alias, link)| {
            let at = field.at(alias.as_str());
            self.names.identity_provider(alias, &at).and_then(|alias| {
                FederatedIdentityRepresentation {
                    identity_provider: None,
                    user_id: link.user_id.clone(),
                    user_name: link.user_name.clone(),
                }
                .link(self.realm(), id, alias)
                .map_err(|errors| within(&at, errors))
            })
        }))
    }

    /// The consents of the user `id`, granted at the time of the import.
    fn consents(
        &self,
        field: &FieldPath,
        id: UserId,
        document: &UserDocument,
    ) -> Validated<Vec<UserConsent>> {
        all(document.consents.iter().map(|(client, scopes)| {
            let at = field.at(client.as_str());
            let client = self.names.client_at(client, &at);
            let scopes = all(scopes.iter().map(|scope| self.names.scope(scope, &at)));
            both(client, scopes).map(|(client, scopes)| {
                UserConsent::new(self.realm(), id, client, self.now).granting(scopes, self.now)
            })
        }))
    }
}
