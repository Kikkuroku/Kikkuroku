use kc_authn::required_action::ActionEvent;
use kc_authn::vocabulary::event_detail;
use kc_authn::{AuthResult, Duplicate, Failure, StepContext};
use kc_core::user_profile::{Claimed, addressed, named, release_unverified};
use kc_model::vocabulary::attribute;
use kc_model::{Email, EventKind, IdentityProvider, User, Username};
use kc_storage::ErrorKind;

use super::{DuplicateAttribute, Existing, FirstLogin};
use crate::profile::username;

/// The account a new account for `first` would collide with: the one a step found, else the
/// one with the profile's e-mail (where e-mails are unique), else the one with its username.
/// Where e-mails are unique, an account also collides when its e-mail is the new username, or
/// its username the new e-mail.
pub(super) async fn existing_account(
    ctx: &StepContext<'_>,
    first: &FirstLogin,
) -> AuthResult<Option<(User, Existing)>> {
    let realm = ctx.realm.context();
    let users = ctx.tx.users();
    if let Some(existing) = first.existing {
        return Ok(users
            .get(realm, existing.user)
            .await?
            .map(|user| (user, existing)));
    }
    let by_email = match &first.profile.email {
        Some(email) if ctx.realm.login.email.requires_unique_email() => {
            match users.get_by_email(realm, email).await {
                Ok(user) => user,
                Err(err) if err.kind() == ErrorKind::Duplicate => None,
                Err(err) => return Err(err.into()),
            }
        }
        _ => None,
    };
    let name = username(&first.profile, &first.identity);
    let found = match by_email {
        Some(user) => Some((user, DuplicateAttribute::Email)),
        None => match &name {
            Some(name) => users
                .get_by_username(realm, name)
                .await?
                .map(|user| (user, DuplicateAttribute::Username)),
            None => None,
        },
    };
    let found = match found {
        Some(found) => Some(found),
        None => crossed(ctx, first.profile.email.as_ref(), name.as_ref()).await?,
    };
    Ok(found.map(|(user, duplicate)| {
        let existing = Existing {
            user: user.id,
            duplicate,
        };
        (user, existing)
    }))
}

/// Takes the profile's e-mail address, when the provider proved it, off an account that holds
/// it unverified, and gives the event to record. Where that account cannot be without the
/// address it keeps it and stays the colliding account, which only its password proves.
/// Nothing happens for unproven addresses and accounts a step found already.
pub(super) async fn release_claim(
    ctx: &StepContext<'_>,
    first: &FirstLogin,
) -> AuthResult<Option<ActionEvent>> {
    let proven = first
        .profile
        .email
        .as_ref()
        .filter(|_| first.profile.email_verified && first.existing.is_none());
    let Some(address) = proven else {
        return Ok(None);
    };
    Ok(
        match release_unverified(ctx.tx, ctx.realm, address).await? {
            Claimed::Free | Claimed::Verified(_) | Claimed::Stuck(_) => None,
            Claimed::Released(claimant) => Some(
                ActionEvent::new(EventKind::UpdateEmail)
                    .for_user(claimant.id)
                    .with_detail(event_detail::PREVIOUS_EMAIL, address.as_str())
                    .with_detail(
                        event_detail::REASON,
                        event_detail::UNVERIFIED_CLAIM_RELEASED,
                    ),
            ),
        },
    )
}

/// The account whose e-mail is the new account's `name`, else the one whose username is its
/// `email`.
async fn crossed(
    ctx: &StepContext<'_>,
    email: Option<&Email>,
    name: Option<&Username>,
) -> AuthResult<Option<(User, DuplicateAttribute)>> {
    let by_name = match name {
        Some(name) => addressed(ctx.tx, ctx.realm, name).await?,
        None => None,
    };
    Ok(match (by_name, email) {
        (Some(user), _) => Some((user, DuplicateAttribute::Email)),
        (None, Some(email)) => named(ctx.tx, ctx.realm, email)
            .await?
            .map(|user| (user, DuplicateAttribute::Username)),
        (None, None) => None,
    })
}

/// `user`, unless it cannot take the identity: disabled, or linked to another identity of the
/// identity's provider.
pub(super) async fn linkable(
    ctx: &StepContext<'_>,
    first: &FirstLogin,
    user: User,
) -> AuthResult<Result<User, Failure>> {
    if !user.enabled {
        return Ok(Err(Failure::UserDisabled));
    }
    let linked_elsewhere = ctx
        .tx
        .federated_identities()
        .get(ctx.realm.context(), user.id, &first.identity.provider)
        .await?
        .is_some_and(|link| link.subject != first.identity.subject);
    Ok(if linked_elsewhere {
        Err(Failure::NotAuthenticated)
    } else {
        Ok(user)
    })
}

/// Whether `user` has the profile's e-mail, verified on both sides: by the account, and by a
/// provider whose e-mails the realm trusts.
pub(super) fn same_verified_email(user: &User, first: &FirstLogin) -> bool {
    first.profile.email_verified
        && user
            .email
            .as_ref()
            .is_some_and(|own| own.verified && Some(&own.address) == first.profile.email.as_ref())
}

/// What the existing account and the new one share, as a page shows it.
pub(super) fn duplicate(user: &User, existing: Existing) -> Duplicate {
    match existing.duplicate {
        DuplicateAttribute::Email => Duplicate {
            attribute: attribute::EMAIL,
            value: user
                .email_address()
                .map(Email::as_str)
                .unwrap_or_default()
                .to_owned(),
        },
        DuplicateAttribute::Username => Duplicate {
            attribute: attribute::USERNAME,
            value: user.username.to_string(),
        },
    }
}

/// What pages call the identity's provider: its display name, else its alias.
pub(super) async fn provider_name(ctx: &StepContext<'_>, first: &FirstLogin) -> AuthResult<String> {
    Ok(ctx
        .tx
        .identity_providers()
        .get_by_alias(ctx.realm.context(), &first.identity.provider)
        .await?
        .and_then(|provider: IdentityProvider| provider.display_name)
        .unwrap_or_else(|| first.identity.provider.to_string()))
}
