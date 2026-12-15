use std::collections::BTreeSet;

use axum::Json;
use axum::http::StatusCode;
use kc_core::MemberDomains;
use kc_core::user_profile::{NewUser, ProfileTarget, crossed_identities};
use kc_federation::Adoption;
use kc_model::{AdminResource, Alias, Quota, Refusals, User, UserId};

use crate::error::AdminError;
use crate::extract::{Body, Ids};
use crate::quota::admit;
use crate::representation::{UserRepresentation, profile_error};
use crate::request::{AdminRequest, Change, ManageUser, ManageUsers};
use crate::version::{Precondition, Versioned};
use crate::violation::Refusal;
use crate::vocabulary::segment;

use super::federation::{federation_error, locked};
use super::{UserPath, find};

/// Aliases of the realm's enabled required actions.
async fn enabled_actions<P>(request: &AdminRequest<P>) -> Result<BTreeSet<Alias>, AdminError> {
    Ok(request
        .tx
        .required_actions()
        .list(request.context())
        .await?
        .into_iter()
        .filter(|action| action.enabled)
        .map(|action| action.alias)
        .collect())
}

/// Refuses a username that is another user's e-mail address, and an e-mail address that is
/// another user's username; plain duplicates are the storage's to refuse.
async fn uncrossed<P>(request: &AdminRequest<P>, user: &User) -> Result<(), AdminError> {
    let crossed = crossed_identities(request.tx.as_ref(), &request.realm, user).await?;
    if crossed.is_empty() {
        Ok(())
    } else {
        Err(crossed
            .iter()
            .map(profile_error)
            .collect::<Refusals>()
            .into())
    }
}

/// New users get the realm's default required actions and join its default groups.
pub(super) async fn create(
    request: AdminRequest<ManageUsers>,
    Body(body): Body<UserRepresentation>,
) -> Result<(StatusCode, Json<UserRepresentation>), AdminError> {
    let actions = request
        .tx
        .required_actions()
        .list(request.context())
        .await?;
    let enabled: BTreeSet<Alias> = actions
        .iter()
        .filter(|action| action.enabled)
        .map(|action| action.alias.clone())
        .collect();
    let target = ProfileTarget::New(NewUser {
        id: UserId::generate(),
        realm: request.context(),
        created_at: request.now,
    });
    let unlocked = BTreeSet::new();
    let validators = body
        .checked(
            request.tx.as_ref(),
            target,
            &request.realm,
            (request.state.validators(), &unlocked),
        )
        .await;
    let applied = body.apply(target, &request.realm, &enabled, (&validators, &unlocked))?;
    uncrossed(&request, &applied).await?;
    let defaults = actions
        .into_iter()
        .filter(|action| action.enabled && action.default_action)
        .map(|action| action.alias);
    let quotas = request.state.quotas(&request.tenant);
    admit(request.tx.as_ref(), quotas, Quota::Users, 1).await?;
    let user = request
        .tx
        .users()
        .create(defaults.fold(applied, User::with_required_action))
        .await?;
    for group in &request.realm.defaults.group_ids {
        request
            .tx
            .users()
            .join_group(request.context(), user.id, *group)
            .await?;
    }
    let adoption = request
        .state
        .federations()
        .adopt(request.tx.as_ref(), &request.realm, &user)
        .await
        .map_err(|err| federation_error(&err))?;
    match Box::pin(committed(request, user, adoption.as_ref())).await {
        Ok(representation) => Ok((StatusCode::CREATED, Json(representation))),
        Err(err) => {
            if let Some(adoption) = adoption {
                adoption.withdraw().await;
            }
            Err(err)
        }
    }
}

/// Links the new `user` to the entry a provider made of them, if one did, and commits.
async fn committed(
    request: AdminRequest<ManageUsers>,
    user: User,
    adoption: Option<&Adoption>,
) -> Result<UserRepresentation, AdminError> {
    let user = match adoption {
        Some(adoption) => request.tx.users().update(adoption.adopted(user)).await?,
        None => user,
    };
    let representation = UserRepresentation::of(&user, &request.realm);
    let id = user.id.to_string();
    let change = Change::create(AdminResource::User, &[segment::USERS, &id])
        .with_representation(&representation);
    request.commit([change]).await?;
    Ok(representation)
}

pub(super) async fn update(
    request: AdminRequest<ManageUser>,
    Ids(path): Ids<UserPath>,
    precondition: Precondition,
    Body(body): Body<UserRepresentation>,
) -> Result<Versioned<UserRepresentation>, AdminError> {
    let existing = find(&request, path.user).await?;
    precondition.check(&UserRepresentation::of(&existing, &request.realm))?;
    let actions = enabled_actions(&request).await?;
    let locked = locked(&request, &existing).await?.attributes;
    let target = ProfileTarget::Existing(&existing);
    let validators = body
        .checked(
            request.tx.as_ref(),
            target,
            &request.realm,
            (request.state.validators(), &locked),
        )
        .await;
    let applied = body.apply(target, &request.realm, &actions, (&validators, &locked))?;
    let outside = MemberDomains::of_member(request.tx.as_ref(), &request.realm, &applied)
        .await?
        .check(&applied);
    if let Some(error) = outside {
        return Err(Refusals::from_iter([profile_error(&error)]).into());
    }
    uncrossed(&request, &applied).await?;
    request
        .state
        .federations()
        .write_profile(request.tx.as_ref(), &request.realm, &applied)
        .await
        .map_err(|err| federation_error(&err))?;
    let user = request.tx.users().update(applied).await?;
    let representation = UserRepresentation::of(&user, &request.realm);
    let id = user.id.to_string();
    let change = Change::update(AdminResource::User, &[segment::USERS, &id])
        .with_representation(&representation);
    request.commit([change]).await?;
    Versioned::new(representation)
}

/// Also deletes credentials, sessions, consents and memberships.
pub(super) async fn remove(
    request: AdminRequest<ManageUser>,
    Ids(path): Ids<UserPath>,
) -> Result<StatusCode, AdminError> {
    let existing = find(&request, path.user).await?;
    if existing.is_service_account() {
        return Err(AdminError::conflict(&Refusal::ServiceAccount));
    }
    request
        .state
        .federations()
        .delete_user(request.tx.as_ref(), &request.realm, &existing)
        .await
        .map_err(|err| federation_error(&err))?;
    request
        .tx
        .users()
        .delete(request.context(), existing.id)
        .await?;
    let id = existing.id.to_string();
    let change = Change::delete(AdminResource::User, &[segment::USERS, &id]);
    request.commit([change]).await?;
    Ok(StatusCode::NO_CONTENT)
}
