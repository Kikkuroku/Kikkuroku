use std::collections::{BTreeMap, BTreeSet};

use kc_authz::{CompileErrorKind, Policies};
use kc_model::authz::Policy;
use kc_model::validation::{FieldPath, Refused, Validated};
use kc_model::{EntityKind, Invalid};

use super::super::Step;
use super::super::written::Written;
use crate::transfer::document::AuthorizationDocument;
use crate::transfer::snapshot::ServerSnapshot;
use crate::violation::Refusal;
use crate::vocabulary::document as member;

use super::LeftOut;

/// Fails when an aggregate among `policies` contains itself.
pub(super) fn acyclic(field: &FieldPath, policies: &[Written<Policy>]) -> Validated<()> {
    let complete: Vec<Policy> = policies
        .iter()
        .map(|policy| policy.complete.clone())
        .collect();
    Policies::compile(&complete).map(|_| ()).map_err(|error| {
        let at = field.at(member::POLICIES);
        vec![match error.kind() {
            CompileErrorKind::Cycle => Refused::new(at, Refusal::PolicyCycle),
            CompileErrorKind::Unknown => Refused::new(
                at,
                Invalid::Unknown {
                    kind: EntityKind::Policy,
                },
            ),
        }]
    })
}

/// What `current` holds that `document` leaves out.
pub(super) fn left_out(document: &AuthorizationDocument, current: &ServerSnapshot) -> LeftOut {
    LeftOut {
        scopes: unnamed(
            &current.scopes,
            document.scopes.iter().map(|scope| &scope.name),
            |scope| scope.id,
        ),
        resources: unnamed(
            &current.resources,
            document.resources.iter().map(|resource| &resource.name),
            |resource| resource.id,
        ),
        policies: unnamed(
            &current.policies,
            document.policies.iter().map(|policy| &policy.name),
            |policy| policy.id,
        ),
        permissions: unnamed(
            &current.permissions,
            document
                .permissions
                .iter()
                .map(|permission| &permission.name),
            |permission| permission.id,
        ),
    }
}

/// The ids of what `held` has under names `named` leaves out.
fn unnamed<'a, N: Ord + 'a, T, I>(
    held: &BTreeMap<N, T>,
    named: impl Iterator<Item = &'a N>,
    id: impl Fn(&T) -> I,
) -> Vec<I> {
    let named: BTreeSet<&N> = named.collect();
    held.iter()
        .filter(|(name, _)| !named.contains(name))
        .map(|(_, entity)| id(entity))
        .collect()
}

/// The creations and updates of `written`.
pub(super) fn writes<T: Clone + PartialEq>(
    written: &[Written<T>],
    creation: impl Fn(T) -> Step,
    update: impl Fn(T) -> Step,
) -> Vec<Step> {
    written
        .iter()
        .flat_map(|written| {
            written
                .creation()
                .map(&creation)
                .into_iter()
                .chain(written.update().map(&update))
        })
        .collect()
}
