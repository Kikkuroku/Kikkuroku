use kc_model::validation::{FieldPath, Refused};
use kc_model::{Invalid, ValueMatching};
use regex::Regex;

use crate::vocabulary::document as member;

use super::mapping::IdpMappingRepresentation;

impl<R, G> IdpMappingRepresentation<R, G> {
    /// The role the mapping grants, if any.
    pub fn role(&self) -> Option<&R> {
        match self {
            Self::HardcodedRole { role } | Self::ClaimToRole { role, .. } => Some(role),
            Self::HardcodedAttribute { .. }
            | Self::ClaimToAttribute { .. }
            | Self::HardcodedGroup { .. }
            | Self::ClaimsToGroup { .. }
            | Self::UsernameTemplate { .. }
            | Self::HardcodedSessionNote { .. }
            | Self::Custom { .. } => None,
        }
    }

    /// The field errors of an unusable mapping at `at`.
    pub fn refusals(&self, at: &FieldPath) -> Vec<Refused> {
        if let Self::HardcodedSessionNote { note, .. } = self {
            return note
                .trim()
                .is_empty()
                .then(|| Refused::new(at.at(member::NOTE), Invalid::Required))
                .into_iter()
                .collect();
        }
        let Self::ClaimsToGroup { conditions, .. } = self else {
            return Vec::new();
        };
        let at = at.at(member::CONDITIONS);
        let empty = conditions
            .is_empty()
            .then(|| Refused::new(at.clone(), Invalid::Empty));
        let patterns = conditions
            .iter()
            .enumerate()
            .filter(|(_, condition)| condition.matching == ValueMatching::Pattern)
            .filter_map(|(index, condition)| {
                Regex::new(&condition.value).err().map(|err| {
                    Refused::new(
                        at.index(index).at(member::VALUE),
                        Invalid::Malformed {
                            reason: err.to_string(),
                        },
                    )
                })
            });
        empty.into_iter().chain(patterns).collect()
    }

    /// The group the mapping joins, if any.
    pub fn group(&self) -> Option<&G> {
        match self {
            Self::HardcodedGroup { group } | Self::ClaimsToGroup { group, .. } => Some(group),
            Self::HardcodedRole { .. }
            | Self::HardcodedAttribute { .. }
            | Self::ClaimToAttribute { .. }
            | Self::ClaimToRole { .. }
            | Self::UsernameTemplate { .. }
            | Self::HardcodedSessionNote { .. }
            | Self::Custom { .. } => None,
        }
    }

    /// The mapping with its role and group references replaced through `role` and `group`.
    pub fn resolve<R2, G2, E>(
        self,
        role: impl FnOnce(R) -> Result<R2, E>,
        group: impl FnOnce(G) -> Result<G2, E>,
    ) -> Result<IdpMappingRepresentation<R2, G2>, E> {
        use IdpMappingRepresentation as M;
        Ok(match self {
            M::HardcodedRole { role: granted } => M::HardcodedRole {
                role: role(granted)?,
            },
            M::HardcodedAttribute { attribute, value } => {
                M::HardcodedAttribute { attribute, value }
            }
            M::ClaimToAttribute { claim, attribute } => M::ClaimToAttribute { claim, attribute },
            M::ClaimToRole {
                claim,
                value,
                role: granted,
            } => M::ClaimToRole {
                claim,
                value,
                role: role(granted)?,
            },
            M::HardcodedGroup { group: joined } => M::HardcodedGroup {
                group: group(joined)?,
            },
            M::ClaimsToGroup {
                conditions,
                group: joined,
            } => M::ClaimsToGroup {
                conditions,
                group: group(joined)?,
            },
            M::UsernameTemplate { template } => M::UsernameTemplate { template },
            M::HardcodedSessionNote { note, value } => M::HardcodedSessionNote { note, value },
            M::Custom { provider, config } => M::Custom { provider, config },
        })
    }
}
