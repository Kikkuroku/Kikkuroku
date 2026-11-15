use std::collections::BTreeSet;

use kc_core::Reference;
use kc_model::authz::{AdminPermission, DecisionStrategy, Effect, Grant, PolicyOwner};
use kc_model::validation::{Refusals, Validated, validated};
use kc_model::{AdminPermissionId, FieldPath, Invalid, PermissionName, PolicyId, Refused};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::vocabulary::authz::{
    ACCESS, CLIENTS, GRANT, GROUPS, ORGANIZATIONS, POLICIES, ROLES, TARGETS, USERS,
};

/// A fine-grained admin permission: what it grants or refuses on which entities, to the admins
/// its policies permit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AdminPermissionRepresentation {
    /// Read-only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<AdminPermissionId>,
    pub name: PermissionName,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub grant: Grant,
    #[serde(default)]
    pub effect: Effect,
    /// The policies selecting the admins the permission applies to.
    pub policies: BTreeSet<PolicyId>,
    #[serde(default)]
    pub strategy: DecisionStrategy,
}

impl From<&AdminPermission> for AdminPermissionRepresentation {
    fn from(permission: &AdminPermission) -> Self {
        Self {
            id: Some(permission.id),
            name: permission.name.clone(),
            description: permission.description.clone(),
            grant: permission.grant.clone(),
            effect: permission.effect,
            policies: permission.policies.clone(),
            strategy: permission.strategy,
        }
    }
}

/// The member of a grant's type, its targets' ids as references, and whether it allows
/// anything and names any entity.
fn grant_parts(grant: &Grant) -> (&'static str, Vec<(String, Reference)>, bool, bool) {
    fn named<I: Ord + ToString + Copy>(
        ids: Option<&BTreeSet<I>>,
        reference: fn(I) -> Reference,
    ) -> (Vec<(String, Reference)>, bool) {
        ids.map_or((Vec::new(), false), |ids| {
            (
                ids.iter()
                    .map(|id| (id.to_string(), reference(*id)))
                    .collect(),
                ids.is_empty(),
            )
        })
    }
    match grant {
        Grant::Users { targets, access } => {
            let (ids, empty) = named(targets.named(), Reference::User);
            (USERS, ids, access.is_empty(), empty)
        }
        Grant::Groups { targets, access } => {
            let (ids, empty) = named(targets.named(), Reference::Group);
            (GROUPS, ids, access.is_empty(), empty)
        }
        Grant::Clients { targets, access } => {
            let (ids, empty) = named(targets.named(), Reference::Client);
            (CLIENTS, ids, access.is_empty(), empty)
        }
        Grant::Roles { targets, access } => {
            let (ids, empty) = named(targets.named(), Reference::Role);
            (ROLES, ids, access.is_empty(), empty)
        }
        Grant::Organizations { targets, access } => {
            let (ids, empty) = named(targets.named(), Reference::Organization);
            (ORGANIZATIONS, ids, access.is_empty(), empty)
        }
    }
}

impl AdminPermissionRepresentation {
    /// `base` with this representation applied: the grant allows something on some entity, and
    /// some policy selects admins. Whether what it names exists is left to the caller
    /// ([`Self::references`]).
    pub fn apply(self, base: &AdminPermission) -> Validated<AdminPermission> {
        let (kind, _, no_access, no_targets) = grant_parts(&self.grant);
        let at = |member: &str| FieldPath::member(GRANT).at(kind).at(member);
        let refusals: Refusals = no_access
            .then(|| Refused::new(at(ACCESS), Invalid::Required))
            .into_iter()
            .chain(no_targets.then(|| Refused::new(at(TARGETS), Invalid::Required)))
            .chain(
                self.policies
                    .is_empty()
                    .then(|| Refused::new(POLICIES, Invalid::Required)),
            )
            .collect();
        validated(
            AdminPermission {
                name: self.name,
                description: self.description,
                grant: self.grant,
                effect: self.effect,
                policies: self.policies,
                strategy: self.strategy,
                ..base.clone()
            },
            refusals,
        )
    }

    /// The policies and the entities the permission names, at their members.
    pub fn references(&self) -> Vec<(FieldPath, Reference)> {
        let (kind, targets, _, _) = grant_parts(&self.grant);
        self.policies
            .iter()
            .map(|id| {
                (
                    FieldPath::member(POLICIES).at(id.to_string()),
                    Reference::Policy(PolicyOwner::Realm, *id),
                )
            })
            .chain(targets.into_iter().map(|(id, reference)| {
                (
                    FieldPath::member(GRANT).at(kind).at(TARGETS).at(id),
                    reference,
                )
            }))
            .collect()
    }
}
