use serde::{Deserialize, Serialize};

/// Families a client session keeps at most; the oldest go first.
pub const MAX_TOKEN_FAMILIES: usize = 16;

/// The refresh tokens of a client session, by family. Tokens a grant issues anew start a family;
/// a refresh continues the family of the token presented. Under rotation only a family's newest
/// token is usable, so a stolen one shows when it is presented after its successor.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RefreshTokenState {
    /// Oldest first.
    #[serde(default)]
    pub families: Vec<TokenFamily>,
}

/// One chain of refresh tokens.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenFamily {
    /// The `jti` of the token that started the family, which every token of it names.
    pub id: String,
    /// `jti` of the newest issued token.
    pub latest: String,
    /// The token presented last.
    pub presented: Option<PresentedToken>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PresentedToken {
    pub id: String,
    pub uses: u32,
}

impl RefreshTokenState {
    pub fn family(&self, id: &str) -> Option<&TokenFamily> {
        self.families.iter().find(|family| family.id == id)
    }

    /// The state with `jti` the newest token of `family`, which starts if it is not kept;
    /// beyond [`MAX_TOKEN_FAMILIES`] the oldest go.
    #[must_use]
    pub fn issued(self, family: &str, jti: &str) -> Self {
        if self.family(family).is_some() {
            return self.changed(family, |kept| TokenFamily {
                latest: jti.to_owned(),
                ..kept
            });
        }
        let started = TokenFamily {
            id: family.to_owned(),
            latest: jti.to_owned(),
            presented: None,
        };
        let families: Vec<TokenFamily> = self.families.into_iter().chain([started]).collect();
        let excess = families.len().saturating_sub(MAX_TOKEN_FAMILIES);
        Self {
            families: families.into_iter().skip(excess).collect(),
        }
    }

    /// The state with `presented` the token of `family` presented last.
    #[must_use]
    pub fn presented(self, family: &str, presented: &PresentedToken) -> Self {
        self.changed(family, |kept| TokenFamily {
            presented: Some(presented.clone()),
            ..kept
        })
    }

    /// The state without `family`, whose tokens are no longer usable under rotation.
    #[must_use]
    pub fn without(self, family: &str) -> Self {
        Self {
            families: self
                .families
                .into_iter()
                .filter(|kept| kept.id != family)
                .collect(),
        }
    }

    fn changed(self, family: &str, change: impl Fn(TokenFamily) -> TokenFamily) -> Self {
        Self {
            families: self
                .families
                .into_iter()
                .map(|kept| {
                    if kept.id == family {
                        change(kept)
                    } else {
                        kept
                    }
                })
                .collect(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ids(state: &RefreshTokenState) -> Vec<(&str, &str)> {
        state
            .families
            .iter()
            .map(|family| (family.id.as_str(), family.latest.as_str()))
            .collect()
    }

    #[test]
    fn grants_start_families_and_refreshes_continue_them() {
        let state = RefreshTokenState::default()
            .issued("a", "a")
            .issued("b", "b")
            .issued("a", "a2");
        assert_eq!(ids(&state), [("a", "a2"), ("b", "b")]);
        let presented = state.presented(
            "b",
            &PresentedToken {
                id: "b".to_owned(),
                uses: 1,
            },
        );
        assert_eq!(
            presented
                .family("b")
                .and_then(|family| family.presented.clone()),
            Some(PresentedToken {
                id: "b".to_owned(),
                uses: 1
            })
        );
        assert_eq!(ids(&presented.without("a")), [("b", "b")]);
    }

    #[test]
    fn the_oldest_families_go_first() {
        let state = (0..=MAX_TOKEN_FAMILIES).fold(RefreshTokenState::default(), |state, n| {
            let id = n.to_string();
            state.issued(&id, &id)
        });
        assert_eq!(state.families.len(), MAX_TOKEN_FAMILIES);
        assert!(state.family("0").is_none());
        assert!(state.family(&MAX_TOKEN_FAMILIES.to_string()).is_some());
    }

    #[test]
    fn a_family_that_is_gone_starts_again_under_its_name() {
        let state = RefreshTokenState::default().issued("a", "a").without("a");
        assert_eq!(ids(&state.issued("a", "a3")), [("a", "a3")]);
    }
}
