//! Whom the policies of a resource server judge, and what they grant.

use std::collections::BTreeSet;

use kc_authz::protection::{Granted, Protection, Requested};
use kc_core::{AuthorizationFacts, StoredFacts};
use kc_model::vocabulary::claim;
use kc_model::{Client, ClientId, ClientScope};
use serde_json::Value;

use super::super::GrantContext;
use super::super::pipeline::realm_scopes;
use super::{Asking, claims};
use crate::claims::Claims;
use crate::error::OAuthResult;

/// The claims of a token that name the client it was issued to.
const CLIENT_CLAIMS: [&str; 2] = [claim::CLIENT_ID, claim::AUTHORIZED_PARTY];

/// Whose request the policies judge.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Judged {
    /// The client the token was issued to: it asks for itself, or the resource server asks
    /// about a request made to it through that client.
    Holder,
    /// Another client the token names as audience, which gets the result: it is granted what
    /// the policies grant both it and the token's client.
    Both,
}

impl Judged {
    fn of(requester: ClientId, holder: ClientId, server: ClientId) -> Self {
        if requester == holder || requester == server {
            Self::Holder
        } else {
            Self::Both
        }
    }
}

/// What `protection`, the policies of `server`, grants `asking` of `requested`. The policies
/// know the stored facts about the user, the token's client scopes and the claims `server`
/// reads for the token; a service account has no claims. A requesting client that neither
/// holds the token nor is `server` is judged as well, with the token's scopes it is bound to
/// and itself in the claims naming the client.
pub(super) async fn granted(
    ctx: &GrantContext<'_>,
    server: &Client,
    asking: &Asking,
    protection: &Protection,
    requested: &[Requested],
) -> OAuthResult<Vec<Granted>> {
    let claims = match &asking.token {
        Some(token) => claims::policy_claims(ctx, server, token).await?,
        None => Claims::new(),
    };
    let scopes: Vec<ClientScope> = realm_scopes(ctx)
        .await?
        .into_iter()
        .filter(|scope| asking.scopes.contains(scope.name.as_str()))
        .collect();
    let holder = StoredFacts(ctx.tx)
        .identity(
            ctx.realm.context(),
            asking.user.id,
            Some(asking.client.id),
            ctx.issuer.now,
        )
        .await?
        .with_scopes(scopes.iter().map(|scope| scope.id))
        .with_claims(claims.clone());
    let through_holder = protection.evaluate(&holder, requested).granted();
    Ok(
        match Judged::of(ctx.client.id, asking.client.id, server.id) {
            Judged::Holder => through_holder,
            Judged::Both => {
                let bound = scopes
                    .iter()
                    .filter(|scope| ctx.client.client_scopes.contains_key(&scope.id))
                    .map(|scope| scope.id);
                let asking_client = holder
                    .with_client(ctx.client.id)
                    .with_scopes(bound)
                    .with_claims(as_requester(claims, ctx.client));
                both(
                    through_holder,
                    &protection.evaluate(&asking_client, requested).granted(),
                )
            }
        },
    )
}

/// `claims` with `requester` as the client they name.
fn as_requester(claims: Claims, requester: &Client) -> Claims {
    claims
        .into_iter()
        .map(|(name, value)| {
            if CLIENT_CLAIMS.contains(&name.as_str()) {
                (name, Value::String(requester.client_id.to_string()))
            } else {
                (name, value)
            }
        })
        .collect()
}

/// What both `first` and `second` grant: a resource both grant, with the scopes both grant
/// when it has any.
fn both(first: Vec<Granted>, second: &[Granted]) -> Vec<Granted> {
    first
        .into_iter()
        .filter_map(|granted| {
            let other = second
                .iter()
                .find(|other| other.resource == granted.resource)?;
            let scopes: BTreeSet<_> = granted
                .scopes
                .intersection(&other.scopes)
                .copied()
                .collect();
            (scopes.is_empty() == granted.scopes.is_empty()).then_some(Granted {
                resource: granted.resource,
                scopes,
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use kc_model::{RealmId, ResourceId, ResourceScopeId, TenantContext, TenantId};
    use serde_json::json;

    use super::*;

    const PORTAL: &str = "portal";
    const DEPARTMENT: &str = "department";
    const FINANCE: &str = "finance";

    #[test]
    fn a_client_that_is_neither_the_tokens_nor_the_resource_server_is_judged_too() {
        let [requester, holder, server] = [(); 3].map(|()| ClientId::generate());
        assert_eq!(Judged::of(holder, holder, server), Judged::Holder);
        assert_eq!(Judged::of(server, holder, server), Judged::Holder);
        assert_eq!(Judged::of(requester, holder, server), Judged::Both);
    }

    #[test]
    fn both_grant_the_resources_and_scopes_each_grants() {
        let [plain, scoped, lost, missing] = [(); 4].map(|()| ResourceId::generate());
        let [view, edit, delete] = [(); 3].map(|()| ResourceScopeId::generate());
        let granted = |resource, scopes: &[ResourceScopeId]| Granted {
            resource,
            scopes: scopes.iter().copied().collect(),
        };
        let first = vec![
            granted(plain, &[]),
            granted(scoped, &[view, edit]),
            granted(lost, &[view]),
            granted(missing, &[]),
        ];
        let second = [
            granted(plain, &[]),
            granted(scoped, &[edit, delete]),
            granted(lost, &[delete]),
        ];
        assert_eq!(
            both(first, &second),
            [granted(plain, &[]), granted(scoped, &[edit])]
        );
    }

    #[test]
    fn the_requester_takes_the_place_of_the_tokens_client_in_the_claims() {
        let realm = TenantContext::new(TenantId::generate()).realm(RealmId::generate());
        let requester = Client::new(ClientId::generate(), realm, PORTAL.parse().unwrap());
        let claims: Claims = [
            (claim::CLIENT_ID.to_owned(), json!("spa")),
            (claim::AUTHORIZED_PARTY.to_owned(), json!("spa")),
            (DEPARTMENT.to_owned(), json!(FINANCE)),
        ]
        .into_iter()
        .collect();
        let read = as_requester(claims, &requester);
        assert_eq!(read[claim::CLIENT_ID], PORTAL);
        assert_eq!(read[claim::AUTHORIZED_PARTY], PORTAL);
        assert_eq!(read[DEPARTMENT], FINANCE);
    }
}
