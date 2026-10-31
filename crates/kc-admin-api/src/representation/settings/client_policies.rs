use std::collections::BTreeSet;
use std::time::Duration;

use kc_model::realm::{ClientPolicies, Executor, built_in_profiles};
use kc_model::validation::{Refused, Validated, validated};
use kc_model::{Alias, FieldPath, Invalid, Realm};

use super::SettingsGroup;
use crate::vocabulary::{field, settings};

/// The realm's client policies: profiles of executors, and the policies applying them to the
/// clients and requests their conditions select.
pub type ClientPoliciesRepresentation = ClientPolicies;

impl SettingsGroup for ClientPolicies {
    const SEGMENT: &'static str = settings::CLIENT_POLICIES;

    fn read(realm: &Realm) -> Self {
        realm.client_policies.clone()
    }

    /// Profile names are unique and not those of built-in profiles, policy names are unique,
    /// policies select by at least one condition and apply the realm's or built-in profiles,
    /// and secrets rotate with a positive lifespan no shorter than their grace period and
    /// renewal window.
    fn apply(self, realm: Realm) -> Validated<Realm> {
        let profiles = FieldPath::member(field::PROFILES);
        let policies = FieldPath::member(field::POLICIES);
        let built_in: BTreeSet<Alias> = built_in_profiles()
            .into_iter()
            .map(|profile| profile.name)
            .collect();
        let named: BTreeSet<&Alias> = self
            .profiles
            .iter()
            .map(|profile| &profile.name)
            .chain(&built_in)
            .collect();
        let reserved = self
            .profiles
            .iter()
            .enumerate()
            .filter(|(_, profile)| built_in.contains(&profile.name))
            .map(|(index, _)| {
                Refused::new(profiles.index(index).at(field::NAME), Invalid::Reserved)
            })
            .collect::<Vec<_>>();
        let duplicates = |names: Vec<&Alias>, at: &FieldPath| -> Vec<Refused> {
            names
                .iter()
                .enumerate()
                .filter(|(index, name)| names.iter().take(*index).any(|earlier| earlier == *name))
                .map(|(index, _)| Refused::new(at.index(index).at(field::NAME), Invalid::Duplicate))
                .collect()
        };
        let unknown = self
            .policies
            .iter()
            .enumerate()
            .flat_map(|(index, policy)| {
                let at = policies.index(index);
                policy
                    .profiles
                    .iter()
                    .enumerate()
                    .filter(|(_, name)| !named.contains(name))
                    .map(move |(position, _)| {
                        Refused::new(
                            at.at(field::PROFILES).index(position),
                            Invalid::Malformed {
                                reason: field::UNKNOWN_PROFILE.to_owned(),
                            },
                        )
                    })
                    .collect::<Vec<_>>()
            });
        let unconditional = self
            .policies
            .iter()
            .enumerate()
            .filter(|(_, policy)| policy.conditions.is_empty())
            .map(|(index, _)| {
                Refused::new(policies.index(index).at(field::CONDITIONS), Invalid::Empty)
            });
        let rotations = self
            .profiles
            .iter()
            .enumerate()
            .flat_map(|(index, profile)| {
                let at = profiles.index(index).at(field::EXECUTORS);
                profile
                    .executors
                    .iter()
                    .enumerate()
                    .flat_map(move |(position, executor)| rotation(executor, &at.index(position)))
            });
        let errors: Vec<Refused> = duplicates(
            self.profiles.iter().map(|profile| &profile.name).collect(),
            &profiles,
        )
        .into_iter()
        .chain(duplicates(
            self.policies.iter().map(|policy| &policy.name).collect(),
            &policies,
        ))
        .chain(unknown)
        .chain(unconditional)
        .chain(reserved)
        .chain(rotations)
        .collect();
        validated(
            Realm {
                client_policies: self,
                ..realm
            },
            errors,
        )
    }
}

/// What a secret rotation executor at `at` is refused for.
fn rotation(executor: &Executor, at: &FieldPath) -> Vec<Refused> {
    let Executor::SecretRotation {
        lifespan,
        grace_period,
        renewal_window,
    } = executor
    else {
        return Vec::new();
    };
    let within = |period: &Duration, name: &str| {
        (period > lifespan).then(|| {
            Refused::new(
                at.at(name),
                Invalid::OutOfRange {
                    min: 0,
                    max: lifespan.as_secs(),
                },
            )
        })
    };
    lifespan
        .is_zero()
        .then(|| Refused::new(at.at(field::SECRET_LIFESPAN), Invalid::NotPositive))
        .into_iter()
        .chain(within(grace_period, field::GRACE_PERIOD))
        .chain(within(renewal_window, field::RENEWAL_WINDOW))
        .collect()
}
