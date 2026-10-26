use std::collections::BTreeMap;

use kc_model::Invalid;
use kc_model::validation::{FieldPath, Refused};

use super::ImportReport;
use super::document::{RealmDocument, TenantDocument};
use crate::error::AdminError;
use crate::representation::RealmRepresentation;
use crate::vocabulary::document as member;

/// The most users one import takes: the admin endpoints refuse documents with more, and the
/// command line imports larger documents as their configuration and then users in batches of
/// this size, each in its own transaction.
pub const USERS_PER_IMPORT: usize = 500;

impl RealmDocument {
    /// A document naming `realm` and holding nothing.
    fn naming(realm: &RealmRepresentation) -> Self {
        Self {
            schema: None,
            version: super::FormatVersion::V1,
            realm: realm.clone(),
            localization: BTreeMap::new(),
            client_scopes: Vec::new(),
            roles: Vec::new(),
            clients: Vec::new(),
            groups: Vec::new(),
            users: Vec::new(),
            identity_providers: Vec::new(),
            organizations: Vec::new(),
            policies: Vec::new(),
            permissions: Vec::new(),
        }
    }

    /// The document without its users, and its users as documents naming the same realm, at
    /// most `size` users each.
    #[must_use]
    pub fn in_batches(&self, size: usize) -> (Self, Vec<Self>) {
        let configuration = Self {
            users: Vec::new(),
            ..self.clone()
        };
        let batches = self
            .users
            .chunks(size.max(1))
            .map(|users| Self {
                users: users.to_vec(),
                ..Self::naming(&self.realm)
            })
            .collect();
        (configuration, batches)
    }
}

/// Fails unless `document` holds at most [`USERS_PER_IMPORT`] users.
pub(crate) fn within_one_import(document: &RealmDocument) -> Result<(), AdminError> {
    users_within(document, &FieldPath::root())
}

/// Fails unless each realm of `document` holds at most [`USERS_PER_IMPORT`] users.
pub(crate) fn tenant_within_one_import(document: &TenantDocument) -> Result<(), AdminError> {
    document
        .realms
        .iter()
        .enumerate()
        .try_for_each(|(index, realm)| {
            users_within(realm, &FieldPath::member(member::REALMS).index(index))
        })
}

fn users_within(document: &RealmDocument, at: &FieldPath) -> Result<(), AdminError> {
    if document.users.len() <= USERS_PER_IMPORT {
        return Ok(());
    }
    Err(AdminError::validation(vec![Refused::new(
        at.at(member::USERS),
        Invalid::TooMany {
            max: USERS_PER_IMPORT,
        },
    )]))
}

impl ImportReport {
    /// This report followed by `next`, an import into the same realm after it.
    #[must_use]
    pub fn followed_by(self, next: Self) -> Self {
        let joined = |first: Vec<_>, second: Vec<_>| first.into_iter().chain(second).collect();
        Self {
            realm: next.realm,
            dry_run: self.dry_run || next.dry_run,
            entries: super::Entries {
                created: joined(self.entries.created, next.entries.created),
                updated: joined(self.entries.updated, next.entries.updated),
                unchanged: joined(self.entries.unchanged, next.entries.unchanged),
                skipped: joined(self.entries.skipped, next.entries.skipped),
                deleted: joined(self.entries.deleted, next.entries.deleted),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn documents_split_into_configuration_and_user_batches() {
        let users: Vec<_> = (0..5)
            .map(|index| json!({"username": format!("user{index}")}))
            .collect();
        let document: RealmDocument = serde_json::from_value(json!({
            "version": 1, "realm": {"name": "shop"},
            "roles": [{"name": "reader"}], "users": users,
        }))
        .unwrap();
        let (configuration, batches) = document.in_batches(2);
        assert_eq!(configuration.users.len(), 0);
        assert_eq!(configuration.roles.len(), 1);
        assert_eq!(
            batches
                .iter()
                .map(|batch| batch.users.len())
                .collect::<Vec<_>>(),
            [2, 2, 1]
        );
        assert!(
            batches
                .iter()
                .all(|batch| batch.roles.is_empty() && batch.realm.name == document.realm.name)
        );
    }
}
