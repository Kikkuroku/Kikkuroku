use kc_model::authz::{DecisionStrategy, Logic};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Decision {
    Permit,
    Deny,
}

impl Decision {
    pub const fn of(permits: bool) -> Self {
        if permits { Self::Permit } else { Self::Deny }
    }

    pub const fn permits(self) -> bool {
        matches!(self, Self::Permit)
    }

    /// The decision as `logic` states it: negative logic inverts it.
    #[must_use]
    pub const fn under(self, logic: Logic) -> Self {
        match logic {
            Logic::Positive => self,
            Logic::Negative => Self::of(!self.permits()),
        }
    }
}

/// The decision `strategy` makes of `decisions`; without any, a denial.
pub fn decide_by(
    strategy: DecisionStrategy,
    decisions: impl IntoIterator<Item = Decision>,
) -> Decision {
    let (permits, denials) =
        decisions
            .into_iter()
            .fold((0_usize, 0_usize), |(permits, denials), decision| {
                if decision.permits() {
                    (permits.saturating_add(1), denials)
                } else {
                    (permits, denials.saturating_add(1))
                }
            });
    Decision::of(match strategy {
        DecisionStrategy::Unanimous => permits > 0 && denials == 0,
        DecisionStrategy::Affirmative => permits > 0,
        DecisionStrategy::Consensus => permits > denials,
    })
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    fn decisions(permits: &[bool]) -> Vec<Decision> {
        permits.iter().map(|permit| Decision::of(*permit)).collect()
    }

    #[test]
    fn strategies_count_permits_and_denials() {
        let split = decisions(&[true, false]);
        assert_eq!(
            decide_by(DecisionStrategy::Unanimous, split.clone()),
            Decision::Deny
        );
        assert_eq!(
            decide_by(DecisionStrategy::Affirmative, split.clone()),
            Decision::Permit
        );
        assert_eq!(
            decide_by(DecisionStrategy::Consensus, split),
            Decision::Deny
        );
        let majority = decisions(&[true, true, false]);
        assert_eq!(
            decide_by(DecisionStrategy::Consensus, majority),
            Decision::Permit
        );
        for strategy in [
            DecisionStrategy::Unanimous,
            DecisionStrategy::Affirmative,
            DecisionStrategy::Consensus,
        ] {
            assert_eq!(decide_by(strategy, []), Decision::Deny, "{strategy:?}");
        }
    }

    #[test]
    fn negative_logic_inverts() {
        assert_eq!(Decision::Permit.under(Logic::Negative), Decision::Deny);
        assert_eq!(Decision::Deny.under(Logic::Negative), Decision::Permit);
        assert_eq!(Decision::Deny.under(Logic::Positive), Decision::Deny);
    }

    proptest! {
        #[test]
        fn unanimity_implies_consensus_implies_affirmation(permits in prop::collection::vec(any::<bool>(), 0..8)) {
            let decide = |strategy| decide_by(strategy, decisions(&permits)).permits();
            prop_assert!(!decide(DecisionStrategy::Unanimous) || decide(DecisionStrategy::Consensus));
            prop_assert!(!decide(DecisionStrategy::Consensus) || decide(DecisionStrategy::Affirmative));
        }
    }
}
