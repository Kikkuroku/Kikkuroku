use kc_model::PolicyId;
use kc_model::authz::AdminPermission;

use super::{AccessRequest, AdminPermissions, levels};
use crate::decision::Decision;
use crate::identity::Identity;

/// Why the permissions decide a request as they do, for administrators asking "why can't I".
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Explanation<'a> {
    /// What [`AdminPermissions::decide`] decides.
    pub decision: Option<Decision>,
    /// Every permission covering the request, at the most specific level it covers it, most
    /// specific first.
    pub covering: Vec<Covering<'a>>,
}

/// A permission that speaks to the request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Covering<'a> {
    pub permission: &'a AdminPermission,
    /// 0 is the most specific: the entity itself; then its groups or ancestors nearest first,
    /// then every entity of its type.
    pub level: usize,
    /// What each of its policies decides about the identity.
    pub policies: Vec<(PolicyId, Decision)>,
    /// Whether its policies, combined by its strategy, apply it to the identity.
    pub applies: bool,
    /// Whether it is among the permissions that made the decision.
    pub decided: bool,
}

impl AdminPermissions {
    /// What the permissions decide about `request` by `identity`, and which permissions and
    /// policies decided it.
    pub fn explain(&self, identity: &Identity, request: &AccessRequest) -> Explanation<'_> {
        let levels = levels(request);
        let covering: Vec<(usize, &AdminPermission, bool)> = self
            .permissions
            .iter()
            .filter_map(|permission| {
                let level = levels.iter().position(|covers| covers(&permission.grant))?;
                let applies = self
                    .policies
                    .decide(&permission.policies, permission.strategy, identity)
                    .permits();
                Some((level, permission, applies))
            })
            .collect();
        let deciding = covering
            .iter()
            .filter(|(_, _, applies)| *applies)
            .map(|(level, _, _)| *level)
            .min();
        let explained = covering
            .into_iter()
            .map(|(level, permission, applies)| Covering {
                permission,
                level,
                policies: permission
                    .policies
                    .iter()
                    .map(|id| {
                        let decision = self
                            .policies
                            .get(*id)
                            .map_or(Decision::Deny, |policy| policy.decide(identity));
                        (*id, decision)
                    })
                    .collect(),
                applies,
                decided: applies && Some(level) == deciding,
            });
        Explanation {
            decision: self.decide(identity, request),
            covering: sorted_by_level(explained),
        }
    }
}

/// `covering` with the most specific level first, in the permissions' order within a level.
fn sorted_by_level<'a>(covering: impl Iterator<Item = Covering<'a>>) -> Vec<Covering<'a>> {
    let by_level: std::collections::BTreeMap<(usize, usize), Covering<'a>> = covering
        .enumerate()
        .map(|(order, covering)| ((covering.level, order), covering))
        .collect();
    by_level.into_values().collect()
}
