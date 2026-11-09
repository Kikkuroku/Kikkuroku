use kc_model::vocabulary::{attribute, required_action};
use kc_model::{Alias, Email, FederationEditMode, Realm, RoleContainer, User, UserEmail};
use kc_storage::TenantTransaction;

use crate::error::FederationResult;
use crate::provider::{FederatedUser, GrantRef, GroupRef, ProviderSettings, RoleRef};

/// `grant` with its role by name and its group by path; none when it no longer exists.
pub(super) async fn named(
    tx: &dyn TenantTransaction,
    realm: &Realm,
    grant: &GrantRef,
) -> FederationResult<Option<GrantRef>> {
    let context = realm.context();
    match grant {
        GrantRef::Role(RoleRef::Id(id)) => {
            let Some(role) = tx.roles().get(context, *id).await? else {
                return Ok(None);
            };
            let named = match role.container {
                RoleContainer::Realm => Some(RoleRef::Realm(role.name.to_string())),
                RoleContainer::Client(client) => {
                    tx.clients()
                        .get(context, client)
                        .await?
                        .map(|client| RoleRef::Client {
                            client: client.client_id,
                            role: role.name.to_string(),
                        })
                }
            };
            Ok(named.map(GrantRef::Role))
        }
        GrantRef::Group(GroupRef::Id(id)) => Ok(tx
            .groups()
            .path(context, *id)
            .await?
            .map(|path| GrantRef::Group(GroupRef::Path(path)))),
        named => Ok(Some(named.clone())),
    }
}

/// `user` with the username, the attributes, the enabled state and, from a writable provider,
/// the pending password change of `found`.
pub(super) fn profiled(user: User, settings: ProviderSettings, found: &FederatedUser) -> User {
    let profiled = found.attributes.iter().fold(
        User {
            username: found.username.clone(),
            enabled: found.enabled.unwrap_or(user.enabled),
            ..user
        },
        |user, (name, values)| with_attribute(user, settings, name, values),
    );
    match found.password_change {
        Some(required) if settings.edit_mode == FederationEditMode::Writable => {
            with_update_password(profiled, required)
        }
        _ => profiled,
    }
}

/// `user` asked to change their password at the next sign-in when `required`, and no longer
/// asked otherwise.
fn with_update_password(user: User, required: bool) -> User {
    let required_actions = user
        .required_actions
        .iter()
        .filter(|action| action.as_str() != required_action::UPDATE_PASSWORD)
        .cloned()
        .chain(
            Alias::parse(required_action::UPDATE_PASSWORD)
                .ok()
                .filter(|_| required),
        )
        .collect();
    User {
        required_actions,
        ..user
    }
}

/// `user` with the attribute `name` set to `values`: the e-mail and names go to their
/// fields, taking the first value. See [`verified`] for the e-mail.
fn with_attribute(user: User, settings: ProviderSettings, name: &str, values: &[String]) -> User {
    let first = values.first().filter(|value| !value.is_empty()).cloned();
    match name {
        attribute::EMAIL => {
            let email = first
                .and_then(|value| Email::parse(&value).ok())
                .map(|address| UserEmail {
                    verified: verified(user.email.as_ref(), &address, settings),
                    address,
                });
            User { email, ..user }
        }
        attribute::FIRST_NAME => User {
            first_name: first,
            ..user
        },
        attribute::LAST_NAME => User {
            last_name: first,
            ..user
        },
        _ => {
            let attributes = user
                .attributes
                .iter()
                .filter(|(existing, _)| existing.as_str() != name)
                .map(|(existing, values)| (existing.clone(), values.clone()))
                .chain((!values.is_empty()).then(|| (name.to_owned(), values.to_vec())))
                .collect();
            User { attributes, ..user }
        }
    }
}

/// Whether the provider's `address` counts as verified: as the user's own address was, when
/// it is the same; else when the provider's addresses are trusted. A writable provider's
/// unverified address is the user's own, written there by the realm, so it stays unverified.
fn verified(current: Option<&UserEmail>, address: &Email, settings: ProviderSettings) -> bool {
    match current.filter(|email| email.address == *address) {
        Some(email) if email.verified => true,
        Some(_) if settings.edit_mode == FederationEditMode::Writable => false,
        _ => settings.trust_email,
    }
}
