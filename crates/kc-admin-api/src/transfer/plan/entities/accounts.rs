use kc_core::service_account;
use kc_model::validation::{FieldPath, Refused, Validated, both};
use kc_model::{Client, GrantType, Group};

use super::super::ids;
use super::super::select::GroupInput;
use super::super::written::Written;
use crate::representation::GroupRepresentation;
use crate::transfer::document::ClientDocument;
use crate::violation::Refusal;
use crate::vocabulary::document as member;

use super::{Context, PlannedGroup, PlannedServiceAccount};

impl Context<'_> {
    pub(super) fn service_account(
        &self,
        field: &FieldPath,
        document: &ClientDocument,
        client: &Client,
    ) -> Validated<Option<PlannedServiceAccount>> {
        let at = field.at(member::SERVICE_ACCOUNT_ROLES);
        let uses_grant = client
            .oidc()
            .is_some_and(|oidc| oidc.grant_types.contains(&GrantType::ClientCredentials));
        if !uses_grant {
            return if document.service_account_roles.is_empty() {
                Ok(None)
            } else {
                Err(vec![Refused::new(at, Refusal::NoServiceAccount)])
            };
        }
        let roles = self.names.roles(&document.service_account_roles, &at);
        if let Some(held) = self.snapshot.service_accounts.get(&client.id) {
            return roles.map(|roles| {
                Some(PlannedServiceAccount::Held {
                    user: held.user,
                    grants: roles.difference(&held.roles).copied().collect(),
                    revokes: held.roles.difference(&roles).copied().collect(),
                })
            });
        }
        let id = ids::service_account(client.id);
        let user = service_account(self.realm(), client, id, self.now)
            .map_err(|err| vec![Refused::new(field.at(member::CLIENT_ID), err)]);
        both(user, roles).map(|(user, roles)| {
            Some(PlannedServiceAccount::New {
                user: Box::new(user),
                roles,
            })
        })
    }

    pub(in crate::transfer::plan) fn group(
        &self,
        input: &GroupInput<'_>,
    ) -> Validated<PlannedGroup> {
        let current = input.current.clone();
        let base = current.clone().unwrap_or_else(|| Group {
            organization_id: input.organization,
            ..Group::new(input.id, self.realm(), input.document.name.clone())
        });
        let group = GroupRepresentation {
            id: None,
            name: input.document.name.clone(),
            description: input.document.description.clone(),
            parent_id: input.parent,
            organization_id: None,
            attributes: input.document.attributes.clone(),
            path: None,
        }
        .apply(base);
        self.names
            .roles(&input.document.roles, &input.field.at(member::ROLES))
            .map(|role_mappings| PlannedGroup {
                group: Written::whole(
                    Group {
                        role_mappings,
                        ..group
                    },
                    current,
                ),
                path: input.path.clone(),
            })
    }
}
