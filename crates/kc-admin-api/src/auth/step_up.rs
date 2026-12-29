use kc_model::Realm;
use kc_model::Timestamp;
use kc_model::realm::StepUpPolicy;
use kc_oidc::endpoint::ActiveToken;
use kc_oidc::step_up::stepped_up;

use super::{AdminAction, AdminActor};
use crate::error::AdminError;

/// The step-up `realm` asks of its administrators before changes that `token`'s session has
/// not done. Service accounts sign nobody in and are never asked.
pub(crate) fn pending(realm: &Realm, token: &ActiveToken, now: Timestamp) -> Option<StepUpPolicy> {
    let policy = realm.admin.step_up.as_ref()?;
    let session = token.session.as_ref().map(|(session, _)| session);
    let done = token.user.is_service_account()
        || stepped_up(
            session,
            policy.reauthentication,
            policy.level.as_ref(),
            &realm.acr_levels,
            now,
        );
    (!done).then(|| policy.clone())
}

/// Fails with the step-up challenge (RFC 9470) when one of `actions` changes something and the
/// actor's session lacks the step-up its realm asks before changes.
pub(crate) fn check(actor: &AdminActor, actions: &[AdminAction]) -> Result<(), AdminError> {
    match &actor.pending_step_up {
        Some(policy) if actions.iter().any(|action| action.changes()) => Err(
            AdminError::insufficient_authentication(policy.reauthentication, policy.level.as_ref()),
        ),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::time::Duration;

    use axum::http::StatusCode;
    use axum::http::header::WWW_AUTHENTICATE;
    use axum::response::IntoResponse;
    use kc_model::{ClientId, RealmId, TenantContext, TenantId, UserId};

    use super::*;
    use crate::auth::{AdminArea, Reach};

    fn actor(pending_step_up: Option<StepUpPolicy>) -> AdminActor {
        AdminActor {
            realm: TenantContext::new(TenantId::generate()).realm(RealmId::generate()),
            reach: Reach::Realm,
            user_id: UserId::generate(),
            client_id: ClientId::generate(),
            roles: BTreeSet::new(),
            organizations: BTreeMap::new(),
            ip_address: None,
            pending_step_up,
            authenticated_at: None,
            session: None,
        }
    }

    #[test]
    fn only_changes_ask_for_a_pending_step_up() {
        let policy = StepUpPolicy {
            reauthentication: Duration::from_secs(300),
            level: None,
        };
        let pending = actor(Some(policy));
        let reads = [
            AdminAction::View(AdminArea::Users),
            AdminAction::Query(AdminArea::Clients),
        ];
        assert!(check(&pending, &reads).is_ok());
        let refused = check(&pending, &[AdminAction::Manage(AdminArea::Users)])
            .err()
            .map(IntoResponse::into_response);
        assert_eq!(
            refused.as_ref().map(axum::response::Response::status),
            Some(StatusCode::UNAUTHORIZED)
        );
        assert_eq!(
            refused
                .as_ref()
                .and_then(|response| response.headers().get(WWW_AUTHENTICATE))
                .and_then(|value| value.to_str().ok()),
            Some(r#"Bearer error="insufficient_user_authentication", max_age="300""#)
        );
        for action in [
            AdminAction::Administer,
            AdminAction::MapRoles,
            AdminAction::ManageMembership,
        ] {
            assert!(check(&pending, &[action]).is_err());
        }
        assert!(check(&actor(None), &[AdminAction::Administer]).is_ok());
    }
}
