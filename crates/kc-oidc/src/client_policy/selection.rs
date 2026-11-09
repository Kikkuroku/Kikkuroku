use std::collections::BTreeSet;

use kc_model::realm::{AccessType, ClientPolicy, Condition, Executor, PolicyState};
use kc_model::{Client, ClientScope, Realm, RoleContainer, RoleName, ScopeName};
use kc_storage::{Page, TenantTransaction};

use crate::error::OAuthResult;

use super::PolicyEvent;

/// What conditions look up besides the event: the realm's client scopes and the names of the
/// client's own roles, each loaded only when a policy selects by it.
#[derive(Debug, Default)]
pub(super) struct Facts {
    scopes: Vec<ClientScope>,
    client_roles: BTreeSet<RoleName>,
}

pub(super) async fn facts(
    tx: &dyn TenantTransaction,
    realm: &Realm,
    client: &Client,
) -> OAuthResult<Facts> {
    let selects_by = |wanted: fn(&Condition) -> bool| {
        realm
            .client_policies
            .policies
            .iter()
            .any(|policy| policy.conditions.iter().any(wanted))
    };
    let scopes = if selects_by(|condition| matches!(condition, Condition::ClientScopes { .. })) {
        tx.client_scopes().list(realm.context()).await?
    } else {
        Vec::new()
    };
    let client_roles = if selects_by(|condition| matches!(condition, Condition::ClientRoles { .. }))
    {
        tx.roles()
            .list(
                realm.context(),
                RoleContainer::Client(client.id),
                None,
                Page::ALL,
            )
            .await?
            .into_iter()
            .map(|role| role.name)
            .collect()
    } else {
        BTreeSet::new()
    };
    Ok(Facts {
        scopes,
        client_roles,
    })
}

/// The executors of the profiles (the realm's or built-in) of the enabled policies that select
/// `event`.
pub(super) fn executors(realm: &Realm, event: &PolicyEvent<'_>, facts: &Facts) -> Vec<Executor> {
    let settings = &realm.client_policies;
    settings
        .policies
        .iter()
        .filter(|policy| selects(policy, event, facts))
        .flat_map(|policy| &policy.profiles)
        .filter_map(|name| settings.profile(name))
        .flat_map(|profile| profile.executors)
        .collect()
}

/// Enabled, no condition votes against, and one votes for.
fn selects(policy: &ClientPolicy, event: &PolicyEvent<'_>, facts: &Facts) -> bool {
    let votes: Vec<Vote> = policy
        .conditions
        .iter()
        .map(|condition| vote(condition, event, facts))
        .collect();
    policy.state == PolicyState::Enabled
        && !votes.contains(&Vote::Against)
        && votes.contains(&Vote::For)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Vote {
    For,
    Against,
    Abstain,
}

impl From<bool> for Vote {
    fn from(matches: bool) -> Self {
        if matches { Self::For } else { Self::Against }
    }
}

fn vote(condition: &Condition, event: &PolicyEvent<'_>, facts: &Facts) -> Vote {
    let client = event.client();
    match condition {
        Condition::AnyClient => Vote::For,
        Condition::Acr { values } => {
            event
                .authorization_request()
                .map_or(Vote::Abstain, |request| {
                    request
                        .acr
                        .values()
                        .iter()
                        .any(|value| values.contains(value))
                        .into()
                })
        }
        Condition::ClientRoles { roles } => facts
            .client_roles
            .iter()
            .any(|role| roles.contains(role))
            .into(),
        Condition::ClientAccessType { types } => types.contains(&access_type(client)).into(),
        Condition::GrantType { grant_types } => match event {
            PolicyEvent::Token { grant, .. } => grant_types.contains(grant).into(),
            PolicyEvent::Configure { .. }
            | PolicyEvent::Authorize { .. }
            | PolicyEvent::PushedRequest { .. }
            | PolicyEvent::Logout { .. }
            | PolicyEvent::Revocation { .. } => Vote::Abstain,
        },
        Condition::ClientScopes { scopes: named } => facts
            .scopes
            .iter()
            .filter(|scope| client.client_scopes.contains_key(&scope.id))
            .any(|scope| named.contains::<ScopeName>(&scope.name))
            .into(),
        Condition::UpdaterContext { contexts } => match event {
            PolicyEvent::Configure { context, .. } => contexts.contains(context).into(),
            PolicyEvent::Authorize { .. }
            | PolicyEvent::PushedRequest { .. }
            | PolicyEvent::Token { .. }
            | PolicyEvent::Logout { .. }
            | PolicyEvent::Revocation { .. } => Vote::Abstain,
        },
    }
}

fn access_type(client: &Client) -> AccessType {
    if client.is_public() {
        AccessType::Public
    } else {
        AccessType::Confidential
    }
}
