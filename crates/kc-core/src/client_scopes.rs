use std::collections::BTreeSet;

use kc_model::vocabulary::separator::SPACE_DELIMITED;
use kc_model::{Client, ClientScope, RealmContext, ScopeBinding, ScopeName};
use kc_storage::{StorageResult, TenantTransaction};

/// The names of the client scopes a request of `client` asks for: the client's default scopes
/// and the optional ones that `scope`, the request's `scope` parameter, names.
pub async fn requested_scopes(
    tx: &dyn TenantTransaction,
    realm: RealmContext,
    client: &Client,
    scope: Option<&str>,
) -> StorageResult<BTreeSet<ScopeName>> {
    Ok(requested(
        client,
        tx.client_scopes().list(realm).await?,
        scope,
    ))
}

fn requested(
    client: &Client,
    scopes: Vec<ClientScope>,
    scope: Option<&str>,
) -> BTreeSet<ScopeName> {
    let named: BTreeSet<&str> = scope
        .into_iter()
        .flat_map(|scope| scope.split(SPACE_DELIMITED))
        .collect();
    scopes
        .into_iter()
        .filter(|candidate| {
            client
                .client_scopes
                .get(&candidate.id)
                .is_some_and(|binding| match binding {
                    ScopeBinding::Default => true,
                    ScopeBinding::Optional => named.contains(candidate.name.as_str()),
                })
        })
        .map(|candidate| candidate.name)
        .collect()
}

#[cfg(test)]
mod tests {
    use kc_model::{ClientId, ClientScopeId, RealmId, TenantContext, TenantId};

    use super::*;

    const DEFAULT: &str = "profile";
    const OPTIONAL: &str = "phone";
    const UNATTACHED: &str = "address";
    const CLIENT: &str = "app";

    #[test]
    fn default_scopes_and_requested_optional_ones_are_requested() {
        let realm = TenantContext::new(TenantId::generate()).realm(RealmId::generate());
        let scope =
            |name: &str| ClientScope::new(ClientScopeId::generate(), realm, name.parse().unwrap());
        let (default, optional, unattached) = (scope(DEFAULT), scope(OPTIONAL), scope(UNATTACHED));
        let client = Client {
            client_scopes: [
                (default.id, ScopeBinding::Default),
                (optional.id, ScopeBinding::Optional),
            ]
            .into(),
            ..Client::new(ClientId::generate(), realm, CLIENT.parse().unwrap())
        };
        let all = || vec![default.clone(), optional.clone(), unattached.clone()];
        let names = |set: BTreeSet<ScopeName>| {
            set.into_iter()
                .map(|name| name.to_string())
                .collect::<Vec<_>>()
        };

        assert_eq!(names(requested(&client, all(), None)), [DEFAULT]);
        let asked = [OPTIONAL, UNATTACHED].join(SPACE_DELIMITED);
        assert_eq!(
            names(requested(&client, all(), Some(&asked))),
            [OPTIONAL, DEFAULT]
        );
    }
}
