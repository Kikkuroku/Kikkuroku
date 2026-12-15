use std::collections::BTreeMap;

use kc_model::Invalid;
use kc_model::validation::{FieldPath, Refused};

use super::ImportReport;
use super::document::{RealmDocument, SettingsDocument, TenantDocument};
use super::size::{PLAIN_PASSWORDS_PER_IMPORT, plain_passwords};
use crate::error::AdminError;
use crate::representation::RealmRepresentation;
use crate::vocabulary::document as member;

/// The most users one import takes: the admin endpoints refuse documents with more, and the
/// command line imports larger documents as their configuration and then users in batches of
/// this size, each in its own transaction.
pub const USERS_PER_IMPORT: usize = 500;

impl RealmDocument {
    /// A document naming `realm` and holding nothing.
    pub(crate) fn naming(realm: &RealmRepresentation) -> Self {
        Self {
            schema: None,
            version: super::FormatVersion::V1,
            realm: realm.clone(),
            settings: SettingsDocument::default(),
            localization: BTreeMap::new(),
            extensions: Vec::new(),
            client_scopes: Vec::new(),
            roles: Vec::new(),
            clients: Vec::new(),
            groups: Vec::new(),
            users: Vec::new(),
            identity_providers: Vec::new(),
            organizations: Vec::new(),
            policies: Vec::new(),
            permissions: Vec::new(),
            extension_modules: Vec::new(),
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

/// Fails unless each realm of `document` holds at most [`USERS_PER_IMPORT`] users and all of
/// them together carry plain-text passwords for at most [`PLAIN_PASSWORDS_PER_IMPORT`] users.
pub(crate) fn tenant_within_one_import(document: &TenantDocument) -> Result<(), AdminError> {
    document
        .realms
        .iter()
        .enumerate()
        .try_for_each(|(index, realm)| {
            too_many_users(realm, &FieldPath::member(member::REALMS).index(index))
                .map_or(Ok(()), |refused| Err(AdminError::validation(vec![refused])))
        })?;
    too_many_plain_passwords(document)
        .map_or(Ok(()), |refused| Err(AdminError::validation(vec![refused])))
}

/// The refusal, at the first user beyond the limit, of a tenant document whose realms together
/// carry plain-text passwords for more than [`PLAIN_PASSWORDS_PER_IMPORT`] users.
fn too_many_plain_passwords(document: &TenantDocument) -> Option<Refused> {
    document
        .realms
        .iter()
        .enumerate()
        .flat_map(|(realm, held)| plain_passwords(held).map(move |user| (realm, user)))
        .nth(PLAIN_PASSWORDS_PER_IMPORT)
        .map(|(realm, user)| {
            Refused::new(
                FieldPath::member(member::REALMS)
                    .index(realm)
                    .at(member::USERS)
                    .index(user)
                    .at(member::PASSWORD),
                Invalid::TooMany {
                    max: PLAIN_PASSWORDS_PER_IMPORT,
                },
            )
        })
}

/// The refusal of the users of `document`, found at `at`, when they are more than
/// [`USERS_PER_IMPORT`].
pub(super) fn too_many_users(document: &RealmDocument, at: &FieldPath) -> Option<Refused> {
    (document.users.len() > USERS_PER_IMPORT).then(|| {
        Refused::new(
            at.at(member::USERS),
            Invalid::TooMany {
                max: USERS_PER_IMPORT,
            },
        )
    })
}

impl ImportReport {
    /// This report followed by `next`, an import into the same realm after it.
    #[must_use]
    pub fn followed_by(self, next: Self) -> Self {
        Self {
            realm: next.realm,
            dry_run: self.dry_run || next.dry_run,
            entries: self.entries.followed_by(next.entries),
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn tenant_documents_carry_a_bounded_number_of_plain_passwords_over_all_realms() {
        let realm = |name: &str, users: usize| {
            let users: Vec<_> = (0..users)
                .map(|index| {
                    json!({"username": format!("user{index}"), "password": {"value": "a plain one"}})
                })
                .collect();
            json!({"version": 1, "realm": {"name": name}, "users": users})
        };
        let tenant = |second: usize| -> TenantDocument {
            serde_json::from_value(json!({
                "version": 1, "tenant": {"name": "globex", "displayName": "Globex"},
                "realms": [realm("one", 30), realm("two", second)],
            }))
            .unwrap()
        };
        assert!(tenant_within_one_import(&tenant(PLAIN_PASSWORDS_PER_IMPORT - 30)).is_ok());
        let refused = tenant_within_one_import(&tenant(PLAIN_PASSWORDS_PER_IMPORT - 29));
        assert_eq!(
            refused.unwrap_err().field_errors(),
            [Refused::new(
                FieldPath::member(member::REALMS)
                    .index(1)
                    .at(member::USERS)
                    .index(PLAIN_PASSWORDS_PER_IMPORT - 30)
                    .at(member::PASSWORD),
                Invalid::TooMany {
                    max: PLAIN_PASSWORDS_PER_IMPORT
                },
            )]
        );
    }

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
