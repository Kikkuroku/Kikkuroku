use std::collections::BTreeMap;

use axum::http::{Method, StatusCode};
use futures::{TryStreamExt, stream};
use kc_admin_api::representation::RoleRepresentation;
use kc_admin_api::transfer::{RoleDocument, RoleRefs};
use kc_model::{Attributes, RoleName};
use serde::{Deserialize, Serialize};

use crate::error::CompatError;
use crate::native::Native;
use crate::vocabulary::{param, segment};

use super::{NO_NAME, role_id};

/// Keycloak's `RoleRepresentation`. Unknown members are ignored.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct KcRole {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) description: Option<String>,
    #[serde(default)]
    pub(super) composite: bool,
    #[serde(default)]
    pub(super) client_role: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) container_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) attributes: Option<Attributes>,
}

impl KcRole {
    /// The role as a realm document holds it, with `composites`.
    pub(crate) fn into_document(self, composites: RoleRefs) -> Result<RoleDocument, CompatError> {
        let name = self
            .name
            .as_deref()
            .and_then(|name| RoleName::parse(name).ok())
            .ok_or_else(|| CompatError::status(StatusCode::BAD_REQUEST, NO_NAME))?;
        Ok(RoleDocument {
            name,
            description: self.description,
            attributes: self.attributes.unwrap_or_default(),
            composites,
            supervises: RoleRefs::default(),
        })
    }

    pub(super) fn of(role: RoleRepresentation, realm: &str) -> Self {
        Self {
            id: role.id.map(|id| id.to_string()),
            name: Some(role.name.to_string()),
            description: role.description,
            composite: role.composite,
            client_role: role.client.is_some(),
            container_id: Some(
                role.client
                    .map_or_else(|| realm.to_owned(), |client| client.to_string()),
            ),
            attributes: Some(role.attributes),
        }
    }

    /// Where the role lives: the client or realm its body names, else `fallback`.
    pub(super) fn owner_or(&self, fallback: &Owner) -> Owner {
        match (&self.container_id, self.client_role) {
            (None, _) => fallback.clone(),
            (Some(client), true) => Owner::Client(client.clone()),
            (Some(_), false) => Owner::Realm,
        }
    }
}

/// Who owns roles: the realm or a client (by internal id).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Owner {
    Realm,
    Client(String),
}

impl Owner {
    /// The realm, or the client the path names.
    pub(crate) fn of(params: &BTreeMap<String, String>) -> Self {
        params
            .get(param::CLIENT)
            .map_or(Self::Realm, |client| Self::Client(client.clone()))
    }

    /// The native path of the owner's roles.
    pub(super) fn roles(&self) -> Vec<String> {
        match self {
            Self::Realm => vec![segment::ROLES.to_owned()],
            Self::Client(client) => vec![
                segment::CLIENTS.to_owned(),
                client.clone(),
                segment::ROLES.to_owned(),
            ],
        }
    }

    pub(super) fn matches(&self, role: &RoleRepresentation) -> bool {
        match self {
            Self::Realm => role.client.is_none(),
            Self::Client(client) => role.client.is_some_and(|id| id.to_string() == *client),
        }
    }
}

/// Sends `method` to `prefix` followed by the id of each role, one role at a time as the native
/// API links roles.
pub(crate) async fn link_roles(
    native: &Native,
    prefix: &[&str],
    roles: &[KcRole],
    owner: &Owner,
    method: Method,
) -> Result<StatusCode, CompatError> {
    stream::iter(roles.iter().map(Ok))
        .try_for_each(|role| link_role(native, prefix, role, owner, method.clone()))
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn link_role(
    native: &Native,
    prefix: &[&str],
    role: &KcRole,
    owner: &Owner,
    method: Method,
) -> Result<(), CompatError> {
    let id = role_id(native, role, owner).await?;
    let path: Vec<&str> = prefix.iter().copied().chain([id.as_str()]).collect();
    native.empty(method, &path, None::<&()>).await.map(|_| ())
}
