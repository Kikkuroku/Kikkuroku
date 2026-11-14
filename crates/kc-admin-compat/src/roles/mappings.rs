use std::collections::{BTreeMap, BTreeSet};

use axum::http::Method;
use futures::{TryStreamExt, stream};
use kc_admin_api::representation::RoleRepresentation;
use serde::Serialize;
use serde_json::Value;

use crate::error::CompatError;
use crate::json::{member, text};
use crate::native::Native;
use crate::vocabulary::{param, segment};

use super::model::{KcRole, Owner};

/// Keycloak's `MappingsRepresentation`.
#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct KcMappings {
    #[serde(skip_serializing_if = "Vec::is_empty")]
    realm_mappings: Vec<KcRole>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    client_mappings: BTreeMap<String, KcClientMappings>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct KcClientMappings {
    id: String,
    client: String,
    mappings: Vec<KcRole>,
}

/// `roles` grouped as Keycloak lists a user's role mappings.
pub(crate) async fn mappings(
    native: &Native,
    realm: &str,
    roles: Vec<RoleRepresentation>,
) -> Result<KcMappings, CompatError> {
    let clients: BTreeSet<String> = roles
        .iter()
        .filter_map(|role| role.client.map(|client| client.to_string()))
        .collect();
    let client_ids: BTreeMap<String, String> = stream::iter(clients.into_iter().map(Ok))
        .and_then(|client| async move {
            let client_id = client_id_of(native, &client).await?;
            Ok::<_, CompatError>((client, client_id))
        })
        .try_collect()
        .await?;
    let (realm_roles, client_roles): (Vec<_>, Vec<_>) =
        roles.into_iter().partition(|role| role.client.is_none());
    Ok(KcMappings {
        realm_mappings: of_owner(realm_roles, &Owner::Realm, realm),
        client_mappings: client_ids
            .into_iter()
            .map(|(client, client_id)| {
                let mappings =
                    KcClientMappings::of(client, client_id.clone(), &client_roles, realm);
                (client_id, mappings)
            })
            .collect(),
    })
}

/// The public `clientId` of the client with the internal id `client`.
async fn client_id_of(native: &Native, client: &str) -> Result<String, CompatError> {
    let found: Value = native
        .expect(Method::GET, &[segment::CLIENTS, client], &[], None::<&()>)
        .await?;
    Ok(text(member(&found, param::CLIENT_ID)).unwrap_or_default())
}

impl KcClientMappings {
    /// The roles of `client` among `roles`.
    pub(super) fn of(
        client: String,
        client_id: String,
        roles: &[RoleRepresentation],
        realm: &str,
    ) -> Self {
        let owner = Owner::Client(client.clone());
        let mappings = roles
            .iter()
            .filter(|role| owner.matches(role))
            .cloned()
            .map(|role| KcRole::of(role, realm))
            .collect();
        Self {
            id: client,
            client: client_id,
            mappings,
        }
    }
}

/// Converts native roles of `owner` for Keycloak.
pub(crate) fn of_owner(roles: Vec<RoleRepresentation>, owner: &Owner, realm: &str) -> Vec<KcRole> {
    roles
        .into_iter()
        .filter(|role| owner.matches(role))
        .map(|role| KcRole::of(role, realm))
        .collect()
}
