use std::collections::BTreeSet;

use kc_core::{AuthorizationFacts, StoredFacts, built_in_client_role, effective_roles};
use kc_model::vocabulary::management;
use kc_model::{ImpersonationExchange, RoleId, User, UserId, UserSession, Username};

use super::acr;
use super::acting::{start, stop};
use super::exchange::Exchange;
use crate::endpoint::ActiveToken;
use crate::error::{OAuthError, OAuthResult, Reason};
use crate::grant::GrantContext;
use crate::issue::TokenResponse;
use crate::organization::OrganizationSelection;
use crate::restriction::AudienceRestriction;
use crate::scope::GrantedScopes;

/// Starts acting for the requested user in a new session bound to the actor's, ending the
/// actor's previous impersonation; requesting oneself only ends it. Unknown, disabled and
/// forbidden subjects are refused alike, and so are users holding a role the actor does not
/// supervise. The tokens keep to the organizations the actor's login chose.
pub(super) async fn impersonate(
    ctx: &GrantContext<'_>,
    subject: &ActiveToken,
    granted: &GrantedScopes,
    restriction: &AudienceRestriction,
    requested: &str,
) -> OAuthResult<TokenResponse> {
    let allowed = ctx
        .client
        .oidc()
        .is_some_and(|settings| settings.impersonation == ImpersonationExchange::Enabled);
    if !allowed {
        return Err(Reason::ImpersonationDisabled.into());
    }
    let actor = &subject.user;
    let organizations = subject.organizations();
    let actor_session = subject
        .session
        .as_ref()
        .map(|(session, _)| session)
        .filter(|session| session.impersonated_by.is_none())
        .ok_or_else(refused)?;
    if names(requested, actor) {
        let ended = stop(ctx, actor_session).await?;
        return issue(
            ctx,
            actor,
            &ended,
            granted,
            acr(subject),
            restriction,
            &organizations,
        )
        .await;
    }
    let target = target(ctx, actor, requested).await?.ok_or_else(refused)?;
    let session = start(ctx, actor, actor_session, &target, granted).await?;
    issue(
        ctx,
        &target,
        &session,
        granted,
        None,
        restriction,
        &organizations,
    )
    .await
}

async fn issue(
    ctx: &GrantContext<'_>,
    user: &User,
    session: &UserSession,
    granted: &GrantedScopes,
    acr: Option<&str>,
    restriction: &AudienceRestriction,
    organizations: &OrganizationSelection,
) -> OAuthResult<TokenResponse> {
    Exchange {
        user,
        session: Some(session),
        granted,
        acr,
        restriction,
        actor: None,
        organizations,
    }
    .access_token(ctx)
    .await
}

fn refused() -> OAuthError {
    Reason::ImpersonationRefused.into()
}

/// Whether `requested` names `user`, read as [`requested_user`] reads it.
fn names(requested: &str, user: &User) -> bool {
    match requested.parse::<UserId>() {
        Ok(id) => id == user.id,
        Err(_) => Username::parse(requested).is_ok_and(|username| username == user.username),
    }
}

/// The user `actor` may act as: enabled, not a service account and holding no role the actor
/// does not supervise, with the actor holding `realm-management: impersonation`.
async fn target(
    ctx: &GrantContext<'_>,
    actor: &User,
    requested: &str,
) -> OAuthResult<Option<User>> {
    let realm = ctx.realm.context();
    let impersonation = built_in_client_role(
        ctx.realm.id,
        management::CLIENT_ID,
        management::role::IMPERSONATION,
    );
    if !effective_roles(ctx.tx, realm, actor.id)
        .await?
        .contains(&impersonation)
    {
        return Ok(None);
    }
    let Some(target) = requested_user(ctx, requested)
        .await?
        .filter(|user| user.enabled && !user.is_service_account())
    else {
        return Ok(None);
    };
    let facts = StoredFacts(ctx.tx);
    let supervised = facts.supervised(realm, actor.id).await?;
    let held = facts.held_roles(realm, target.id).await?;
    Ok(supervises(&supervised, &held).then_some(target))
}

/// Whether the roles `supervised` cover every role `held`.
fn supervises(supervised: &BTreeSet<RoleId>, held: &BTreeSet<RoleId>) -> bool {
    held.is_subset(supervised)
}

/// The user a `requested_subject` names: an id or a username.
async fn requested_user(ctx: &GrantContext<'_>, requested: &str) -> OAuthResult<Option<User>> {
    let realm = ctx.realm.context();
    let found = match (requested.parse::<UserId>(), Username::parse(requested)) {
        (Ok(id), _) => ctx.tx.users().get(realm, id).await?,
        (Err(_), Ok(username)) => ctx.tx.users().get_by_username(realm, &username).await?,
        (Err(_), Err(_)) => None,
    };
    Ok(found)
}

#[cfg(test)]
mod tests {
    use chrono::Utc;
    use kc_model::{RealmId, TenantContext, TenantId};

    use super::*;

    const JANE: &str = "jane";
    const SHOUTED_JANE: &str = " JANE ";
    const BOB: &str = "bob";

    fn user(username: &str) -> User {
        User::new(
            UserId::generate(),
            TenantContext::new(TenantId::generate()).realm(RealmId::generate()),
            username.parse().unwrap(),
            Utc::now(),
        )
    }

    #[test]
    fn users_are_named_by_id_or_by_username() {
        let jane = user(JANE);
        assert!(names(&jane.id.to_string(), &jane));
        assert!(names(SHOUTED_JANE, &jane));
        assert!(!names(BOB, &jane));
        assert!(!names(&UserId::generate().to_string(), &jane));
    }

    #[test]
    fn an_id_never_names_a_user_by_username() {
        let other = UserId::generate().to_string();
        assert!(!names(&other, &user(&other)));
    }

    #[test]
    fn only_users_whose_roles_are_all_supervised_are_covered() {
        let [first, second] = [RoleId::generate(), RoleId::generate()];
        let supervised = BTreeSet::from([first]);
        assert!(supervises(&supervised, &BTreeSet::new()));
        assert!(supervises(&supervised, &BTreeSet::from([first])));
        assert!(!supervises(&supervised, &BTreeSet::from([first, second])));
        assert!(!supervises(&BTreeSet::new(), &BTreeSet::from([second])));
    }
}
