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

/// The rotation state after the refresh token `jti` was presented, or `None` when the token
/// may not be used. Under rotation only the newest token is usable, and the token presented
/// last may be presented again `max_reuse` times (for retries after lost responses).
pub fn present_refresh_token(
    state: &RefreshTokenState,
    jti: &str,
    policy: RefreshTokenPolicy,
) -> Option<RefreshTokenState> {
    let retry = state
        .presented
        .as_ref()
        .filter(|presented| presented.id == jti);
    let uses = retry.map_or(1, |presented| presented.uses + 1);
    let usable = match policy {
        RefreshTokenPolicy::Reusable => true,
        RefreshTokenPolicy::Rotating { max_reuse } => {
            (state.latest.as_deref() == Some(jti) || retry.is_some())
                && uses <= max_reuse.saturating_add(1)
        }
    };
    usable.then(|| RefreshTokenState {
        presented: Some(PresentedToken {
            id: jti.to_owned(),
            uses,
        }),
        ..state.clone()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn issued(jti: &str) -> RefreshTokenState {
        RefreshTokenState {
            latest: Some(jti.to_owned()),
            presented: None,
        }
    }

    fn reissued(state: RefreshTokenState, jti: &str) -> RefreshTokenState {
        RefreshTokenState {
            latest: Some(jti.to_owned()),
            ..state
        }
    }

    #[test]
    fn rotation_accepts_only_the_newest_token() {
        let policy = RefreshTokenPolicy::Rotating { max_reuse: 0 };
        let used = present_refresh_token(&issued("a"), "a", policy).unwrap();
        let state = reissued(used, "b");
        assert!(present_refresh_token(&state, "a", policy).is_none());
        assert!(present_refresh_token(&state, "b", policy).is_some());
    }

    #[test]
    fn rotation_tolerates_configured_retries() {
        let policy = RefreshTokenPolicy::Rotating { max_reuse: 1 };
        let state = reissued(
            present_refresh_token(&issued("a"), "a", policy).unwrap(),
            "b",
        );
        let retried = present_refresh_token(&state, "a", policy).unwrap();
        assert_eq!(retried.presented.as_ref().unwrap().uses, 2);
        let state = reissued(retried, "c");
        assert!(present_refresh_token(&state, "a", policy).is_none());
    }

    #[test]
    fn public_clients_rotate_unless_a_key_binds_their_tokens() {
        let rotating = RefreshTokenPolicy::Rotating { max_reuse: 0 };
        let generous = RefreshTokenPolicy::Rotating { max_reuse: 2 };
        assert_eq!(
            policy_for(RefreshTokenPolicy::Reusable, true, false),
            rotating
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
    fn reusable_tokens_are_always_accepted() {
        let state = reissued(issued("a"), "b");
        assert!(present_refresh_token(&state, "a", RefreshTokenPolicy::Reusable).is_some());
    }
}
