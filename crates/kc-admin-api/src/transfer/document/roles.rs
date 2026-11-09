use std::collections::{BTreeMap, BTreeSet};

use kc_model::{Attributes, ClientIdentifier, RoleName};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::representation::ProtocolMapperRepresentation;

/// A role by natural key: a realm role, or a role of the client `client`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RoleRef {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client: Option<ClientIdentifier>,
    pub name: RoleName,
}

/// Roles by natural key: realm roles by name, client roles by `clientId` and name.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RoleRefs {
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub realm: BTreeSet<RoleName>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub clients: BTreeMap<ClientIdentifier, BTreeSet<RoleName>>,
}

impl RoleRefs {
    pub fn refs(&self) -> impl Iterator<Item = RoleRef> + '_ {
        let realm = self.realm.iter().map(|name| RoleRef {
            client: None,
            name: name.clone(),
        });
        let clients = self.clients.iter().flat_map(|(client, names)| {
            names.iter().map(|name| RoleRef {
                client: Some(client.clone()),
                name: name.clone(),
            })
        });
        realm.chain(clients)
    }

    pub fn is_empty(&self) -> bool {
        self.realm.is_empty() && self.clients.values().all(BTreeSet::is_empty)
    }
}

/// A protocol mapper referring to roles and clients by natural key.
pub type MapperDocument = ProtocolMapperRepresentation<RoleRef, ClientIdentifier>;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RoleDocument {
    pub name: RoleName,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Attributes::is_empty")]
    pub attributes: Attributes,
    #[serde(default, skip_serializing_if = "RoleRefs::is_empty")]
    pub composites: RoleRefs,
    /// Roles the role supervises.
    #[serde(default, skip_serializing_if = "RoleRefs::is_empty")]
    pub supervises: RoleRefs,
}
