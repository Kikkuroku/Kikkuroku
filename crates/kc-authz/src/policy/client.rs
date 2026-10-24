use std::collections::BTreeSet;

use kc_model::ClientId;

use super::Policy;
use crate::decision::Decision;
use crate::identity::Identity;

/// Permits requests made through the listed clients.
#[derive(Debug)]
pub(super) struct ClientRule(BTreeSet<ClientId>);

impl ClientRule {
    pub(super) const fn new(clients: BTreeSet<ClientId>) -> Self {
        Self(clients)
    }
}

impl Policy for ClientRule {
    fn decide(&self, identity: &Identity) -> Decision {
        Decision::of(
            identity
                .client()
                .is_some_and(|client| self.0.contains(&client)),
        )
    }
}
