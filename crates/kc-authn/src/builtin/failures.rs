use kc_core::{Factor, Verdict, after_success, record_failure};
use kc_model::realm::BruteForceProtection;
use kc_model::{EventKind, LoginFailures, Realm, Timestamp, User, UserId};
use kc_storage::{GuardKey, TenantTransaction};

use crate::engine::FlowContext;
use crate::error::AuthResult;
use crate::required_action::ActionEvent;
use crate::vocabulary::event_detail;

/// Whether `failures` lock their user out now: a step then refuses the user's answers without
/// checking or counting them.
pub(crate) fn locked(failures: Option<&LoginFailures>, now: Timestamp) -> bool {
    failures.is_some_and(|failures| failures.is_locked(now))
}

/// `user`'s failures, for a step about to check an answer. Where the realm counts failures the
/// step first takes the user's turn: of answers checked at once the one finishing second fails
/// with a retryable conflict, so none is checked against failures that miss the others.
pub(crate) async fn attempts(
    tx: &dyn TenantTransaction,
    realm: &Realm,
    user: UserId,
) -> AuthResult<Option<LoginFailures>> {
    if matches!(realm.brute_force, BruteForceProtection::Enabled(_)) {
        tx.guard(GuardKey::LoginAttempts(user)).await?;
    }
    Ok(tx.login_failures().get(realm.context(), user).await?)
}

/// Clears from `user`'s failures what a successful check of `factor` proves.
pub(crate) async fn succeeded(
    ctx: &FlowContext<'_>,
    user: &User,
    failures: Option<LoginFailures>,
    factor: Factor,
) -> AuthResult<()> {
    let Some(previous) = failures else {
        return Ok(());
    };
    match after_success(&previous, factor) {
        Some(kept) => {
            ctx.tx.login_failures().put(kept).await?;
        }
        None => {
            ctx.tx
                .login_failures()
                .delete(ctx.realm.context(), user.id)
                .await?;
        }
    }
    Ok(())
}

/// Counts a failed attempt and disables the user when the realm's policy says so; returns the
/// lockout the failure caused.
pub(crate) async fn record(
    ctx: &FlowContext<'_>,
    user: &User,
    previous: Option<LoginFailures>,
    factor: Factor,
) -> AuthResult<Option<ActionEvent>> {
    let BruteForceProtection::Enabled(policy) = &ctx.realm.brute_force else {
        return Ok(None);
    };
    let realm = ctx.realm.context();
    let previous = previous.unwrap_or_else(|| LoginFailures::none(realm, user.id));
    let (failures, verdict) = record_failure(
        previous,
        policy,
        factor,
        ctx.request.ip_address,
        ctx.request.now,
    );
    let failures = ctx.tx.login_failures().put(failures).await?;
    if verdict == Verdict::PermanentlyLocked {
        ctx.tx
            .users()
            .update(User {
                enabled: false,
                ..user.clone()
            })
            .await?;
    }
    Ok(lockout(user, &failures, verdict))
}

/// The event of the lockout `verdict` stands for.
fn lockout(user: &User, failures: &LoginFailures, verdict: Verdict) -> Option<ActionEvent> {
    let event = |kind| {
        ActionEvent::new(kind)
            .for_user(user.id)
            .with_detail(event_detail::NUM_FAILURES, failures.failures.to_string())
    };
    match verdict {
        Verdict::Allowed => None,
        Verdict::LockedUntil(until) => Some(
            event(EventKind::UserDisabledByTemporaryLockout)
                .with_detail(event_detail::NOT_BEFORE, until.to_string()),
        ),
        Verdict::PermanentlyLocked => Some(event(EventKind::UserDisabledByPermanentLockout)),
    }
}

#[cfg(test)]
mod tests {
    use kc_model::{RealmId, TenantContext, TenantId, TimeDelta, Timestamp, UserId, Username};

    use super::*;

    #[test]
    fn lockouts_are_recorded_with_the_count_of_failures() {
        let realm = TenantContext::new(TenantId::generate()).realm(RealmId::generate());
        let user = User::new(
            UserId::generate(),
            realm,
            Username::parse("ada").unwrap(),
            Timestamp::now(),
        );
        let failures = LoginFailures {
            failures: 3,
            ..LoginFailures::none(realm, user.id)
        };
        assert_eq!(lockout(&user, &failures, Verdict::Allowed), None);
        let until = Timestamp::now() + TimeDelta::minutes(1);
        let temporary = lockout(&user, &failures, Verdict::LockedUntil(until)).unwrap();
        assert_eq!(temporary.kind, EventKind::UserDisabledByTemporaryLockout);
        assert_eq!(temporary.user, Some(user.id));
        assert_eq!(
            temporary.details.get(event_detail::NUM_FAILURES),
            Some(&"3".to_owned())
        );
        assert_eq!(
            temporary.details.get(event_detail::NOT_BEFORE),
            Some(&until.to_string())
        );
        assert_eq!(
            lockout(&user, &failures, Verdict::PermanentlyLocked).map(|event| event.kind),
            Some(EventKind::UserDisabledByPermanentLockout)
        );
        assert!(!locked(None, Timestamp::now()));
    }
}
