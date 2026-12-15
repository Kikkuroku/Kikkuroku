//! How much one realm document may hold for the admin endpoints to import it in one request.

use kc_model::validation::{FieldPath, Refused, validated};
use kc_model::{Invalid, RealmContext};
use kc_storage::{Page, TenantTransaction};

use super::batch::{USERS_PER_IMPORT, too_many_users};
use super::document::{
    ClientDocument, GroupDocument, OrganizationDocument, PasswordDocument, RealmDocument,
};
use super::export::users_after;
use crate::error::AdminError;
use crate::vocabulary::document as member;

/// The most entities besides users one import takes through the admin endpoints: roles, client
/// scopes, clients with their roles and authorization, groups at every depth, identity
/// providers, organizations with their groups, policies, permissions, extensions and modules.
pub const ENTITIES_PER_IMPORT: usize = 10_000;

/// The most users one import through the admin endpoints may carry a plain-text password for:
/// each costs a password hash, computed within the request. Passwords given as hashes do not
/// count.
pub const PLAIN_PASSWORDS_PER_IMPORT: usize = 50;

/// The most users the admin endpoint exports within one realm document: as many as one import
/// takes. Larger realms export their users page by page.
pub const USERS_PER_EXPORT: usize = USERS_PER_IMPORT;

/// Fails, at the `users` parameter, unless the realm holds at most [`USERS_PER_EXPORT`] users
/// besides service accounts; reads no more than one user beyond that.
pub(crate) async fn within_one_export(
    tx: &dyn TenantTransaction,
    realm: RealmContext,
) -> Result<(), AdminError> {
    let probe = u32::try_from(USERS_PER_EXPORT)
        .unwrap_or(u32::MAX)
        .saturating_add(1);
    let read = users_after(tx, realm, None, Page::first(probe)).await?;
    if read.len() <= USERS_PER_EXPORT {
        return Ok(());
    }
    Err(AdminError::validation(vec![Refused::new(
        member::USERS,
        Invalid::TooMany {
            max: USERS_PER_EXPORT,
        },
    )]))
}

/// Fails unless `document` holds at most [`USERS_PER_IMPORT`](super::USERS_PER_IMPORT) users,
/// [`PLAIN_PASSWORDS_PER_IMPORT`] of them with a plain-text password, and
/// [`ENTITIES_PER_IMPORT`] other entities.
pub(crate) fn within_one_import(document: &RealmDocument) -> Result<(), AdminError> {
    let refusals = [
        too_many_users(document, &FieldPath::root()),
        too_many_plain_passwords(document),
        too_many_entities(document),
    ];
    validated((), refusals.into_iter().flatten()).map_err(AdminError::validation)
}

/// The refusal, at the first user beyond the limit, of a document carrying plain-text passwords
/// for more than [`PLAIN_PASSWORDS_PER_IMPORT`] users.
fn too_many_plain_passwords(document: &RealmDocument) -> Option<Refused> {
    plain_passwords(document)
        .nth(PLAIN_PASSWORDS_PER_IMPORT)
        .map(|index| {
            Refused::new(
                FieldPath::member(member::USERS)
                    .index(index)
                    .at(member::PASSWORD),
                Invalid::TooMany {
                    max: PLAIN_PASSWORDS_PER_IMPORT,
                },
            )
        })
}

/// The positions, among the users of `document`, of those with a plain-text password.
pub(super) fn plain_passwords(document: &RealmDocument) -> impl Iterator<Item = usize> + '_ {
    document
        .users
        .iter()
        .enumerate()
        .filter(|(_, user)| matches!(user.password, Some(PasswordDocument::Plain(_))))
        .map(|(index, _)| index)
}

/// The refusal of a document over [`ENTITIES_PER_IMPORT`], at its largest list.
fn too_many_entities(document: &RealmDocument) -> Option<Refused> {
    let counts = entity_counts(document);
    let total = counts
        .iter()
        .fold(0_usize, |sum, (_, count)| sum.saturating_add(*count));
    counts
        .into_iter()
        .max_by_key(|(_, count)| *count)
        .filter(|_| total > ENTITIES_PER_IMPORT)
        .map(|(list, _)| {
            Refused::new(
                FieldPath::member(list),
                Invalid::TooMany {
                    max: ENTITIES_PER_IMPORT,
                },
            )
        })
}

/// The entities of `document` by the list that holds them, nested ones included.
fn entity_counts(document: &RealmDocument) -> [(&'static str, usize); 10] {
    [
        (member::ROLES, document.roles.len()),
        (member::CLIENT_SCOPES, document.client_scopes.len()),
        (member::CLIENTS, sum(&document.clients, client_entities)),
        (member::GROUPS, groups(&document.groups)),
        (
            member::IDENTITY_PROVIDERS,
            document.identity_providers.len(),
        ),
        (
            member::ORGANIZATIONS,
            sum(&document.organizations, organization_entities),
        ),
        (member::POLICIES, document.policies.len()),
        (member::PERMISSIONS, document.permissions.len()),
        (member::EXTENSIONS, document.extensions.len()),
        (member::EXTENSION_MODULES, document.extension_modules.len()),
    ]
}

/// The items of `list` and what `nested` counts within each.
fn sum<T>(list: &[T], nested: impl Fn(&T) -> usize) -> usize {
    list.iter()
        .map(nested)
        .fold(list.len(), usize::saturating_add)
}

fn groups(list: &[GroupDocument]) -> usize {
    sum(list, |group| groups(&group.sub_groups))
}

fn client_entities(client: &ClientDocument) -> usize {
    let authorization = client.authorization.as_ref().map_or(0, |authorization| {
        [
            authorization.scopes.len(),
            authorization.resources.len(),
            authorization.policies.len(),
            authorization.permissions.len(),
        ]
        .into_iter()
        .fold(0, usize::saturating_add)
    });
    client.roles.len().saturating_add(authorization)
}

fn organization_entities(organization: &OrganizationDocument) -> usize {
    groups(&organization.groups)
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;

    fn document(members: &Value) -> RealmDocument {
        let base = json!({"version": 1, "realm": {"name": "shop"}});
        let merged: serde_json::Map<String, Value> = base
            .as_object()
            .into_iter()
            .chain(members.as_object())
            .flatten()
            .map(|(name, value)| (name.clone(), value.clone()))
            .collect();
        serde_json::from_value(Value::Object(merged)).unwrap()
    }

    fn named(count: usize) -> Vec<Value> {
        (0..count)
            .map(|index| json!({"name": format!("n{index}")}))
            .collect()
    }

    fn users(count: usize, password: &Value) -> Vec<Value> {
        (0..count)
            .map(|index| json!({"username": format!("user{index}"), "password": password}))
            .collect()
    }

    #[test]
    fn plain_passwords_beyond_the_limit_are_refused_and_hashes_are_not_counted() {
        let plain = json!({"value": "a plain password"});
        let full = document(&json!({"users": users(PLAIN_PASSWORDS_PER_IMPORT, &plain)}));
        assert!(within_one_import(&full).is_ok());
        let over = document(&json!({"users": users(PLAIN_PASSWORDS_PER_IMPORT + 1, &plain)}));
        assert_eq!(
            within_one_import(&over).unwrap_err().field_errors(),
            [Refused::new(
                FieldPath::member(member::USERS)
                    .index(PLAIN_PASSWORDS_PER_IMPORT)
                    .at(member::PASSWORD),
                Invalid::TooMany {
                    max: PLAIN_PASSWORDS_PER_IMPORT
                },
            )]
        );
        let hash = json!({"hash": "$argon2id$v=19$m=19456,t=2,p=1$c2FsdHNhbHRzYWx0$aGFzaGhhc2hoYXNoaGFzaGhhc2hoYXNoaGFzaGhhc2g"});
        let hashed = document(&json!({"users": users(PLAIN_PASSWORDS_PER_IMPORT + 1, &hash)}));
        assert!(within_one_import(&hashed).is_ok());
    }

    #[test]
    fn a_document_within_the_limit_is_taken() {
        let full = document(&json!({"roles": named(ENTITIES_PER_IMPORT)}));
        assert_eq!(too_many_entities(&full), None);
        assert!(within_one_import(&full).is_ok());
    }

    #[test]
    fn a_document_over_the_limit_is_refused_at_its_largest_list() {
        let over = document(&json!({
            "clientScopes": named(3),
            "roles": named(ENTITIES_PER_IMPORT - 2),
        }));
        assert_eq!(
            too_many_entities(&over),
            Some(Refused::new(
                FieldPath::member(member::ROLES),
                Invalid::TooMany {
                    max: ENTITIES_PER_IMPORT
                },
            ))
        );
        assert!(within_one_import(&over).is_err());
    }

    #[test]
    fn nested_entities_count() {
        let nested = document(&json!({
            "groups": [{"name": "top", "subGroups": [{"name": "mid", "subGroups": named(4)}]}],
            "clients": [{"clientId": "app", "roles": named(5)}],
            "organizations": [{"alias": "acme", "name": "Acme", "groups": named(2)}],
        }));
        let counts = entity_counts(&nested);
        let of = |list: &str| {
            counts
                .iter()
                .find(|(name, _)| *name == list)
                .map(|(_, count)| *count)
        };
        assert_eq!(of(member::GROUPS), Some(6));
        assert_eq!(of(member::CLIENTS), Some(6));
        assert_eq!(of(member::ORGANIZATIONS), Some(3));
    }
}
