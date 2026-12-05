//! The organization scope: which of the user's organizations a token is about.

use std::collections::BTreeSet;
use std::str::FromStr;

use kc_model::vocabulary::separator::SPACE_DELIMITED;
use kc_model::{Organization, OrganizationId, ScopeParameter, StringMap};

use crate::scope::{GrantedScopes, ScopeRequest};
use crate::vocabulary::{note, scope_argument};

/// What a login asked of the organization scope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OrganizationScope {
    /// One organization: the user's only one, else the one they choose (`organization`).
    Any,
    /// The organizations with these aliases, each of which the user must be a member of
    /// (`organization:<alias>`).
    Aliases(BTreeSet<String>),
    /// Every organization of the user (`organization:*`).
    All,
}

/// Which organizations a token is about.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Resolution {
    Chosen(Vec<Organization>),
    /// The user has to choose one of these.
    Choose(Vec<Organization>),
    /// The user is no member of the organizations with these aliases.
    Refused(Vec<String>),
}

impl OrganizationScope {
    /// What `request` asks of the granted organization scope; `None` when none was granted.
    pub fn of(scopes: &GrantedScopes, request: &ScopeRequest) -> Option<Self> {
        let scope = scopes
            .scopes()
            .iter()
            .find(|scope| scope.parameter == ScopeParameter::Organization)?;
        let arguments: BTreeSet<String> = request.arguments(scope).map(str::to_owned).collect();
        Some(if arguments.contains(scope_argument::ANY) {
            Self::All
        } else if arguments.is_empty() {
            Self::Any
        } else {
            Self::Aliases(arguments)
        })
    }

    /// The alias of the one organization the scope names, if it names one.
    pub fn named(&self) -> Option<&str> {
        match self {
            Self::Aliases(aliases) if aliases.len() == 1 => aliases.first().map(String::as_str),
            Self::Any | Self::Aliases(_) | Self::All => None,
        }
    }

    /// Which of `memberships`, the user's enabled organizations, the token is about.
    pub fn resolve(&self, memberships: Vec<Organization>) -> Resolution {
        match self {
            Self::Any if memberships.len() > 1 => Resolution::Choose(memberships),
            Self::All | Self::Any => Resolution::Chosen(memberships),
            Self::Aliases(aliases) => {
                let missing: Vec<String> = aliases
                    .iter()
                    .filter(|alias| !memberships.iter().any(|o| o.alias == alias.as_str()))
                    .cloned()
                    .collect();
                if missing.is_empty() {
                    Resolution::Chosen(
                        memberships
                            .into_iter()
                            .filter(|o| aliases.contains(o.alias.as_str()))
                            .collect(),
                    )
                } else {
                    Resolution::Refused(missing)
                }
            }
        }
    }
}

/// The organizations a login chose, kept as a note of its client session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OrganizationSelection {
    /// The login asked nothing of the organization scope: every organization of the user.
    Unrestricted,
    Chosen(BTreeSet<OrganizationId>),
}

impl OrganizationSelection {
    /// The selection a session's `notes` keep.
    pub fn of(notes: &StringMap) -> Self {
        notes
            .get(note::ORGANIZATIONS)
            .map_or(Self::Unrestricted, |ids| {
                Self::Chosen(
                    ids.split(SPACE_DELIMITED)
                        .filter_map(|id| OrganizationId::from_str(id).ok())
                        .collect(),
                )
            })
    }

    /// The note keeping `organizations` as the chosen ones.
    pub fn note<'a>(organizations: impl IntoIterator<Item = &'a Organization>) -> (String, String) {
        let ids: Vec<String> = organizations
            .into_iter()
            .map(|organization| organization.id.to_string())
            .collect();
        (note::ORGANIZATIONS.to_owned(), ids.join(SPACE_DELIMITED))
    }

    /// The notes of a client session keeping this selection: `notes` with it written or, for
    /// every organization, left out.
    #[must_use]
    pub fn noted(&self, notes: StringMap) -> StringMap {
        let others = notes
            .into_iter()
            .filter(|(name, _)| name != note::ORGANIZATIONS);
        match self {
            Self::Unrestricted => others.collect(),
            Self::Chosen(ids) => {
                let ids: Vec<String> = ids.iter().map(ToString::to_string).collect();
                others
                    .chain([(note::ORGANIZATIONS.to_owned(), ids.join(SPACE_DELIMITED))])
                    .collect()
            }
        }
    }

    /// The organizations both selections keep.
    #[must_use]
    pub fn within(self, other: &Self) -> Self {
        match (self, other) {
            (kept, Self::Unrestricted) => kept,
            (Self::Unrestricted, Self::Chosen(ids)) => Self::Chosen(ids.clone()),
            (Self::Chosen(ours), Self::Chosen(theirs)) => {
                Self::Chosen(ours.intersection(theirs).copied().collect())
            }
        }
    }

    pub fn keeps(&self, organization: &Organization) -> bool {
        match self {
            Self::Unrestricted => true,
            Self::Chosen(ids) => ids.contains(&organization.id),
        }
    }
}

#[cfg(test)]
mod tests {
    use kc_model::{RealmId, TenantContext, TenantId};

    use super::*;

    fn organization(alias: &str) -> Organization {
        let realm = TenantContext::new(TenantId::generate()).realm(RealmId::generate());
        Organization::new(
            OrganizationId::generate(),
            realm,
            alias,
            alias.parse().unwrap(),
        )
    }

    fn aliases(resolution: &Resolution) -> Vec<&str> {
        match resolution {
            Resolution::Chosen(organizations) | Resolution::Choose(organizations) => organizations
                .iter()
                .map(|organization| organization.alias.as_str())
                .collect(),
            Resolution::Refused(missing) => missing.iter().map(String::as_str).collect(),
        }
    }

    #[test]
    fn the_scope_forms_resolve_against_the_memberships() {
        let both = || vec![organization("acme"), organization("globex")];
        let any = OrganizationScope::Any.resolve(both());
        assert!(matches!(any, Resolution::Choose(_)));
        assert_eq!(aliases(&any), ["acme", "globex"]);
        let only = OrganizationScope::Any.resolve(vec![organization("acme")]);
        assert!(matches!(only, Resolution::Chosen(_)));
        assert_eq!(
            OrganizationScope::Any.resolve(Vec::new()),
            Resolution::Chosen(Vec::new())
        );
        let all = OrganizationScope::All.resolve(both());
        assert!(matches!(all, Resolution::Chosen(_)));
        assert_eq!(aliases(&all), ["acme", "globex"]);
        let named = OrganizationScope::Aliases(BTreeSet::from(["globex".to_owned()]));
        assert_eq!(aliases(&named.resolve(both())), ["globex"]);
        let foreign = OrganizationScope::Aliases(BTreeSet::from(["initech".to_owned()]));
        assert_eq!(
            foreign.resolve(both()),
            Resolution::Refused(vec!["initech".to_owned()])
        );
    }

    #[test]
    fn selections_round_trip_through_notes() {
        let (acme, globex) = (organization("acme"), organization("globex"));
        let notes = StringMap::from([OrganizationSelection::note([&acme])]);
        let selection = OrganizationSelection::of(&notes);
        assert!(selection.keeps(&acme));
        assert!(!selection.keeps(&globex));
        assert!(OrganizationSelection::of(&StringMap::new()).keeps(&globex));
        let none = StringMap::from([OrganizationSelection::note([])]);
        assert!(!OrganizationSelection::of(&none).keeps(&acme));
        assert_eq!(
            OrganizationSelection::of(&selection.noted(StringMap::new())),
            selection
        );
        assert!(OrganizationSelection::Unrestricted.noted(notes).is_empty());
    }

    #[test]
    fn two_selections_keep_what_both_keep() {
        let (acme, globex) = (organization("acme"), organization("globex"));
        let chosen = |organizations: &[&Organization]| {
            OrganizationSelection::Chosen(organizations.iter().map(|o| o.id).collect())
        };
        let any = OrganizationSelection::Unrestricted;
        assert_eq!(any.clone().within(&any), any);
        assert_eq!(any.clone().within(&chosen(&[&acme])), chosen(&[&acme]));
        assert_eq!(chosen(&[&acme]).within(&any), chosen(&[&acme]));
        assert_eq!(
            chosen(&[&acme, &globex]).within(&chosen(&[&globex])),
            chosen(&[&globex])
        );
        assert_eq!(chosen(&[&acme]).within(&chosen(&[&globex])), chosen(&[]));
    }
}
