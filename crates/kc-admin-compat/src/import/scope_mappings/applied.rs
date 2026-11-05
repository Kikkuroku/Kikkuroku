use std::collections::BTreeMap;

use kc_admin_api::transfer::{ClientDocument, ClientScopeDocument, RoleRefs};

use super::{Holder, Unmapped};
use crate::import::representation::is_built_in;

/// `clients` and `scopes` with the roles `mapped` lets each put in tokens. Mappings of the
/// clients every new realm has already are left out; those of anything else the documents do
/// not hold are refused.
pub(crate) fn applied(
    mapped: &BTreeMap<Holder, RoleRefs>,
    clients: Vec<ClientDocument>,
    scopes: Vec<ClientScopeDocument>,
) -> Result<(Vec<ClientDocument>, Vec<ClientScopeDocument>), Unmapped> {
    let held = |holder: &Holder| match holder {
        Holder::Client(id) => {
            is_built_in(id) || clients.iter().any(|client| client.client_id.as_str() == id)
        }
        Holder::ClientScope(name) => scopes.iter().any(|scope| scope.name.as_str() == name),
    };
    if let Some(unknown) = mapped.keys().find(|holder| !held(holder)) {
        return Err(Unmapped::UnknownHolder(unknown.clone()));
    }
    let roles_of = |holder: Holder| mapped.get(&holder).cloned().unwrap_or_default();
    let clients = clients
        .into_iter()
        .map(|client| ClientDocument {
            scope_mappings: roles_of(Holder::Client(client.client_id.to_string())),
            ..client
        })
        .collect();
    let scopes = scopes
        .into_iter()
        .map(|scope| ClientScopeDocument {
            scope_mappings: roles_of(Holder::ClientScope(scope.name.to_string())),
            ..scope
        })
        .collect();
    Ok((clients, scopes))
}

#[cfg(test)]
mod tests {
    use kc_model::RoleName;

    use super::*;

    fn client(id: &str) -> ClientDocument {
        serde_json::from_value(serde_json::json!({"clientId": id})).unwrap()
    }

    fn scope(name: &str) -> ClientScopeDocument {
        serde_json::from_value(serde_json::json!({"name": name})).unwrap()
    }

    fn reader() -> RoleRefs {
        RoleRefs {
            realm: [RoleName::parse("reader").unwrap()].into(),
            ..RoleRefs::default()
        }
    }

    #[test]
    fn holders_get_their_roles_and_built_in_clients_are_left_out() {
        let mapped = BTreeMap::from([
            (Holder::Client("web".to_owned()), reader()),
            (Holder::ClientScope("orders".to_owned()), reader()),
            (Holder::Client("admin-cli".to_owned()), reader()),
        ]);
        let (clients, scopes) = applied(
            &mapped,
            vec![client("web"), client("api")],
            vec![scope("orders")],
        )
        .unwrap();
        assert_eq!(clients[0].scope_mappings, reader());
        assert_eq!(clients[1].scope_mappings, RoleRefs::default());
        assert_eq!(scopes[0].scope_mappings, reader());
    }

    #[test]
    fn holders_the_export_lacks_are_refused() {
        let mapped = BTreeMap::from([(Holder::ClientScope("missing".to_owned()), reader())]);
        assert_eq!(
            applied(&mapped, vec![client("web")], vec![]),
            Err(Unmapped::UnknownHolder(Holder::ClientScope(
                "missing".to_owned()
            )))
        );
    }
}
