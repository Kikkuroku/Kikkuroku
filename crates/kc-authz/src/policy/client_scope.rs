use std::collections::BTreeMap;

use kc_model::ClientScopeId;
use kc_model::authz::ScopeRequirement;

use super::Policy;
use crate::decision::Decision;
use crate::identity::Identity;

/// Permits requests granted every required client scope and at least one of the scopes.
#[derive(Debug)]
pub(super) struct ClientScopeRule(BTreeMap<ClientScopeId, ScopeRequirement>);

impl ClientScopeRule {
    pub(super) const fn new(scopes: BTreeMap<ClientScopeId, ScopeRequirement>) -> Self {
        Self(scopes)
    }
}

impl Policy for ClientScopeRule {
    fn decide(&self, identity: &Identity) -> Decision {
        let required = self
            .0
            .iter()
            .filter(|(_, requirement)| **requirement == ScopeRequirement::Required)
            .all(|(scope, _)| identity.was_granted(*scope));
        let any = self.0.keys().any(|scope| identity.was_granted(*scope));
        Decision::of(required && any)
    }
}
