use std::collections::BTreeSet;

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use kc_core::{
    FieldError, MemberDomains, ProfileContext, ProfileTarget, UserProfile, taken_identities,
};
use kc_federation::FederationErrorKind;
use kc_model::{EventKind, FieldPath, Realm, Refusals, Refused};
use kc_openapi::{Doc, get};

use super::route;
use crate::error::AccountError;
use crate::extract::Body;
use crate::openapi::Api;
use crate::representation::{AccountRepresentation, ProfileRepresentation};
use crate::request::{AccountRequest, DeleteAccount, ManageProfile, ViewProfile};
use crate::state::AccountState;
use crate::vocabulary::{EVENT_DETAIL_LIST_SEPARATOR, event_detail, field, tag};

pub(super) fn routes() -> Api {
    Api::new(tag::PROFILE).route(
        &route(&[]),
        get(
            read,
            Doc::new("Read the account: its profile and what may be done with it")
                .ok::<AccountRepresentation>(),
        )
        .put(
            replace,
            Doc::new("Replace the profile")
                .body::<ProfileRepresentation>()
                .ok::<AccountRepresentation>(),
        )
        .delete(delete, Doc::new("Delete the account").no_content()),
    )
}

/// Deletes the user with their credentials and sessions, and their entry at a writable
/// federation provider; the event keeps the username.
async fn delete(
    request: AccountRequest<DeleteAccount>,
    State(state): State<AccountState>,
) -> Result<StatusCode, AccountError> {
    state
        .federations()
        .delete_user(request.tx.as_ref(), &request.realm, &request.user)
        .await
        .map_err(|_| AccountError::internal())?;
    let event = request
        .event(EventKind::DeleteAccount)
        .with_detail(event_detail::USERNAME, request.user.username.as_str());
    request
        .tx
        .users()
        .delete(request.realm.context(), request.user.id)
        .await?;
    request.commit([event]).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn read(
    request: AccountRequest<ViewProfile>,
    State(state): State<AccountState>,
) -> Result<Json<AccountRepresentation>, AccountError> {
    let locked = locked(&request, &state).await?;
    let account =
        AccountRepresentation::of(&profile(&request.realm).with_locked(&locked), &request.user);
    request.close().await?;
    Ok(Json(account))
}

/// Validated by the realm's user profile in the account context and by the domains of the
/// organizations managing the user; usernames and e-mail addresses other users have are
/// conflicts. A changed e-mail address needs a step-up and is no longer verified.
async fn replace(
    request: AccountRequest<ManageProfile>,
    State(state): State<AccountState>,
    Body(body): Body<ProfileRepresentation>,
) -> Result<Json<AccountRepresentation>, AccountError> {
    let locked = locked(&request, &state).await?;
    let profile = profile(&request.realm)
        .with_validators(state.validators())
        .with_locked(&locked);
    let submitted = body.changes(&profile, &request.user);
    let update = profile
        .validate_checked(
            request.tx.as_ref(),
            ProfileTarget::Existing(&request.user),
            &submitted,
        )
        .await
        .map_err(|errors| AccountError::validation(refusals(errors)))?;
    if update.user().email != request.user.email {
        request.step_up()?;
    }
    let outside = MemberDomains::of_member(request.tx.as_ref(), &request.realm, update.user())
        .await?
        .check(update.user());
    if let Some(error) = outside {
        return Err(AccountError::validation(refusals(vec![error])));
    }
    let taken = taken_identities(request.tx.as_ref(), &request.realm, update.user()).await?;
    if !taken.is_empty() {
        return Err(AccountError::conflict(refusals(taken)));
    }
    let changed = update
        .changed()
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .join(EVENT_DETAIL_LIST_SEPARATOR);
    state
        .federations()
        .write_profile(request.tx.as_ref(), &request.realm, update.user())
        .await
        .map_err(|err| match err.kind() {
            FederationErrorKind::Refused => AccountError::invalid_request(err.to_string()),
            _ => AccountError::internal(),
        })?;
    let user = request.tx.users().update(update.into_user()).await?;
    let event = request
        .event(EventKind::UpdateProfile)
        .with_detail(event_detail::UPDATED_ATTRIBUTES, changed);
    let account = AccountRepresentation::of(&profile, &user);
    request.commit([event]).await?;
    Ok(Json(account))
}

/// The attributes of the user their federation provider owns.
async fn locked<P>(
    request: &AccountRequest<P>,
    state: &AccountState,
) -> Result<BTreeSet<String>, AccountError> {
    state
        .federations()
        .locked(request.tx.as_ref(), &request.realm, &request.user)
        .await
        .map(|locked| locked.attributes)
        .map_err(|_| AccountError::internal())
}

/// The realm's user profile as users see it in the account context.
fn profile(realm: &Realm) -> UserProfile<'_> {
    let profile = UserProfile::for_realm(realm, ProfileContext::Account);
    match &realm.localization {
        Some(localization) => profile.with_localization(localization),
        None => profile,
    }
}

/// `errors` at the attributes they are about.
fn refusals(errors: Vec<FieldError>) -> Refusals {
    errors
        .into_iter()
        .map(|error| {
            let at = FieldPath::root()
                .at(field::ATTRIBUTES)
                .at(error.attribute());
            Refused::new(at, error)
        })
        .collect()
}
