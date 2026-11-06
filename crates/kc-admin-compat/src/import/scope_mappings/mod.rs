//! The scope mappings of a Keycloak realm export: the roles clients and client scopes may put in
//! tokens, as the native `scopeMappings` of clients and client scopes.

use std::collections::{BTreeMap, BTreeSet};

use kc_admin_api::transfer::RoleRefs;
use kc_model::{ClientIdentifier, RoleName};
use serde::Deserialize;

use super::representation::is_keycloak_only;

mod applied;

pub(crate) use self::applied::applied;

/// Keycloak's `ScopeMappingRepresentation`: roles a client or a client scope may hold.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct KcScopeMapping {
    #[serde(default)]
    client: Option<String>,
    #[serde(default)]
    client_scope: Option<String>,
    #[serde(default)]
    roles: Vec<String>,
}

/// Who a scope mapping lets put roles in tokens.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Holder {
    Client(String),
    ClientScope(String),
}

/// Why scope mappings cannot be taken.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Unmapped {
    /// A mapping names neither a client nor a client scope.
    NoHolder,
    /// A role or client name is not valid.
    InvalidName(String),
    /// A mapping names a client or a client scope the export does not hold.
    UnknownHolder(Holder),
}

impl KcScopeMapping {
    /// Keycloak's own clients hold nothing here.
    fn holder(&self) -> Result<Option<Holder>, Unmapped> {
        match (&self.client, &self.client_scope) {
            (Some(client), _) if is_keycloak_only(client) => Ok(None),
            (Some(client), _) => Ok(Some(Holder::Client(client.clone()))),
            (None, Some(scope)) => Ok(Some(Holder::ClientScope(scope.clone()))),
            (None, None) => Err(Unmapped::NoHolder),
        }
    }

    fn role_names(&self) -> Result<BTreeSet<RoleName>, Unmapped> {
        self.roles
            .iter()
            .map(|role| RoleName::parse(role).map_err(|_| Unmapped::InvalidName(role.clone())))
            .collect()
    }
}

/// The roles each holder may put in tokens: the realm's roles of `realm`, and the roles of
/// each client of `clients` (keyed by the roles' client). Roles of Keycloak's own clients are
/// left out.
pub(crate) fn scope_mappings(
    realm: &[KcScopeMapping],
    clients: &BTreeMap<String, Vec<KcScopeMapping>>,
) -> Result<BTreeMap<Holder, RoleRefs>, Unmapped> {
    let realm_roles = realm.iter().map(|mapping| {
        let roles = RoleRefs {
            realm: mapping.role_names()?,
            ..RoleRefs::default()
        };
        Ok(mapping.holder()?.map(|holder| (holder, roles)))
    });
    let client_roles = clients
        .iter()
        .filter(|(owner, _)| !is_keycloak_only(owner))
        .flat_map(|(owner, mappings)| mappings.iter().map(move |mapping| (owner, mapping)))
        .map(|(owner, mapping)| {
            let owner =
                ClientIdentifier::parse(owner).map_err(|_| Unmapped::InvalidName(owner.clone()))?;
            let roles = RoleRefs {
                clients: BTreeMap::from([(owner, mapping.role_names()?)]),
                ..RoleRefs::default()
            };
            Ok(mapping.holder()?.map(|holder| (holder, roles)))
        });
    realm_roles.chain(client_roles).try_fold(
        BTreeMap::new(),
        |merged: BTreeMap<Holder, RoleRefs>, entry: Result<_, Unmapped>| {
            Ok(match entry? {
                Some((holder, roles)) => {
                    let current = merged.get(&holder).cloned().unwrap_or_default();
                    merged
                        .into_iter()
                        .chain([(holder, merge(current, roles))])
                        .collect()
                }
                None => merged,
            })
        },
    )
}

/// The roles of both.
fn merge(left: RoleRefs, right: RoleRefs) -> RoleRefs {
    let clients = right
        .clients
        .into_iter()
        .fold(left.clients, |clients, (client, roles)| {
            let held = clients.get(&client).cloned().unwrap_or_default();
            clients
                .into_iter()
                .chain([(client, held.into_iter().chain(roles).collect())])
                .collect()
        });
    RoleRefs {
        realm: left.realm.into_iter().chain(right.realm).collect(),
        clients,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mapping(client: Option<&str>, scope: Option<&str>, roles: &[&str]) -> KcScopeMapping {
        KcScopeMapping {
            client: client.map(str::to_owned),
            client_scope: scope.map(str::to_owned),
            roles: roles.iter().map(|role| (*role).to_owned()).collect(),
        }
    }

    fn names(raw: &[&str]) -> BTreeSet<RoleName> {
        raw.iter().map(|name| name.parse().unwrap()).collect()
    }

    #[test]
    fn realm_and_client_roles_merge_per_holder() {
        let web = Holder::Client("web".to_owned());
        let orders = Holder::ClientScope("orders".to_owned());
        let mapped = scope_mappings(
            &[
                mapping(Some("web"), None, &["reader"]),
                mapping(None, Some("orders"), &["reader"]),
                mapping(Some("web"), None, &["writer"]),
            ],
            &BTreeMap::from([(
                "backend".to_owned(),
                vec![
                    mapping(Some("web"), None, &["view"]),
                    mapping(None, Some("orders"), &["view", "edit"]),
                ],
            )]),
        )
        .unwrap();
        assert_eq!(mapped[&web].realm, names(&["reader", "writer"]));
        let backend: ClientIdentifier = "backend".parse().unwrap();
        assert_eq!(mapped[&web].clients[&backend], names(&["view"]));
        assert_eq!(mapped[&orders].clients[&backend], names(&["edit", "view"]));
    }

    #[test]
    fn keycloak_s_own_clients_hold_and_give_nothing() {
        let mapped = scope_mappings(
            &[mapping(Some("account"), None, &["reader"])],
            &BTreeMap::from([(
                "account".to_owned(),
                vec![mapping(Some("web"), None, &["view-profile"])],
            )]),
        )
        .unwrap();
        assert!(mapped.is_empty(), "{mapped:?}");
    }

    #[test]
    fn mappings_need_a_holder_and_valid_names() {
        assert_eq!(
            scope_mappings(&[mapping(None, None, &["reader"])], &BTreeMap::new()),
            Err(Unmapped::NoHolder)
        );
        assert!(matches!(
            scope_mappings(&[mapping(Some("web"), None, &[" "])], &BTreeMap::new()),
            Err(Unmapped::InvalidName(_))
        ));
    }
}
