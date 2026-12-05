use kc_model::realm::RefreshTokenPolicy;
use kc_model::{PresentedToken, RefreshTokenState};

/// The policy for refresh tokens of a client: the realm's, but those of a `public` client that
/// no key binds rotate, as a stolen one would otherwise stay usable (RFC 9700 section 4.14.2).
pub(super) fn policy_for(
    realm: RefreshTokenPolicy,
    public: bool,
    bound: bool,
) -> RefreshTokenPolicy {
    match realm {
        RefreshTokenPolicy::Reusable if public && !bound => {
            RefreshTokenPolicy::Rotating { max_reuse: 0 }
        }
        policy => policy,
    }
}

/// The rotation state after the refresh token `jti` of `family` was presented, or `None` when
/// the token may not be used: under every policy when `state` does not keep its family, which
/// is how tokens are revoked. Under rotation only the newest token of its family is usable,
/// and the token presented last may be presented again `max_reuse` times (for retries after
/// lost responses).
pub fn present_refresh_token(
    state: &RefreshTokenState,
    family: &str,
    jti: &str,
    policy: RefreshTokenPolicy,
) -> Option<RefreshTokenState> {
    let chain = state.family(family)?;
    let RefreshTokenPolicy::Rotating { max_reuse } = policy else {
        return Some(state.clone());
    };
    let retry = chain
        .presented
        .as_ref()
        .filter(|presented| presented.id == jti);
    let uses = retry.map_or(1, |presented| presented.uses.saturating_add(1));
    let usable = (chain.latest == jti || retry.is_some()) && uses <= max_reuse.saturating_add(1);
    usable.then(|| {
        state.clone().presented(
            family,
            &PresentedToken {
                id: jti.to_owned(),
                uses,
            },
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROTATING: RefreshTokenPolicy = RefreshTokenPolicy::Rotating { max_reuse: 0 };

    fn issued(family: &str, jti: &str) -> RefreshTokenState {
        RefreshTokenState::default().issued(family, jti)
    }

    #[test]
    fn rotation_accepts_only_the_newest_token_of_its_family() {
        let used = present_refresh_token(&issued("a", "a"), "a", "a", ROTATING).unwrap();
        let state = used.issued("a", "b");
        assert!(present_refresh_token(&state, "a", "a", ROTATING).is_none());
        assert!(present_refresh_token(&state, "a", "b", ROTATING).is_some());
        assert!(
            present_refresh_token(&state, "gone", "b", ROTATING).is_none(),
            "a family the session does not keep"
        );
    }

    #[test]
    fn families_rotate_on_their_own() {
        let state = issued("a", "a").issued("b", "b");
        let used = present_refresh_token(&state, "a", "a", ROTATING)
            .unwrap()
            .issued("a", "a2");
        assert!(present_refresh_token(&used, "b", "b", ROTATING).is_some());
    }

    #[test]
    fn rotation_tolerates_configured_retries() {
        let policy = RefreshTokenPolicy::Rotating { max_reuse: 1 };
        let state = present_refresh_token(&issued("a", "a"), "a", "a", policy)
            .unwrap()
            .issued("a", "b");
        let retried = present_refresh_token(&state, "a", "a", policy).unwrap();
        let uses = retried
            .family("a")
            .and_then(|family| family.presented.as_ref())
            .map(|presented| presented.uses);
        assert_eq!(uses, Some(2));
        let state = retried.issued("a", "c");
        assert!(present_refresh_token(&state, "a", "a", policy).is_none());
    }

    #[test]
    fn public_clients_rotate_unless_a_key_binds_their_tokens() {
        let generous = RefreshTokenPolicy::Rotating { max_reuse: 2 };
        assert_eq!(
            policy_for(RefreshTokenPolicy::Reusable, true, false),
            ROTATING
        );
        assert_eq!(
            policy_for(RefreshTokenPolicy::Reusable, true, true),
            RefreshTokenPolicy::Reusable
        );
        assert_eq!(
            policy_for(RefreshTokenPolicy::Reusable, false, false),
            RefreshTokenPolicy::Reusable
        );
        assert_eq!(policy_for(generous, true, false), generous);
    }

    #[test]
    fn reusable_tokens_are_accepted_while_the_session_keeps_their_family() {
        let state = issued("a", "a").issued("a", "b");
        let reusable = RefreshTokenPolicy::Reusable;
        assert_eq!(
            present_refresh_token(&state, "a", "a", reusable),
            Some(state.clone())
        );
        assert!(
            present_refresh_token(&state, "gone", "x", reusable).is_none(),
            "a revoked family"
        );
    }
}
