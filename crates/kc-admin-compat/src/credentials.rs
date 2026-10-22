use std::collections::BTreeMap;

use axum::extract::Path;
use axum::http::{Method, StatusCode};
use axum::routing::{get, put};
use axum::{Json, Router};
use kc_admin_api::representation::CredentialRepresentation;
use kc_crypto::KeycloakPassword;
use serde::{Deserialize, Serialize};

use crate::context::Ctx;
use crate::error::CompatError;
use crate::users::realm_path;
use crate::vocabulary::{SEPARATOR, capture, credential_type, param, segment};

const UNSUPPORTED_CREDENTIAL: &str =
    "a password credential needs a value or a supported Keycloak password hash";

/// Keycloak's `CredentialRepresentation` when setting a password: in plain as `value`, or hashed
/// as Keycloak exports it, with `secretData` and `credentialData` as JSON in strings.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct KcCredential {
    #[serde(default, rename = "type")]
    kind: Option<String>,
    #[serde(default)]
    value: Option<String>,
    #[serde(default)]
    temporary: bool,
    #[serde(default)]
    secret_data: Option<String>,
    #[serde(default)]
    credential_data: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct KcSecretData {
    value: String,
    #[serde(default)]
    salt: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct KcCredentialData {
    algorithm: String,
    hash_iterations: u32,
    #[serde(default)]
    additional_parameters: BTreeMap<String, Vec<String>>,
}

/// The native body that sets a password, in plain or as an imported hash.
#[derive(Debug, Clone, Serialize)]
#[serde(untagged)]
pub(crate) enum NativePassword {
    Plain { password: String, temporary: bool },
    Hashed { hash: String, temporary: bool },
}

/// Keycloak's credential listing entry.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct KcCredentialMetadata {
    id: String,
    #[serde(rename = "type")]
    kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    user_label: Option<String>,
    created_date: i64,
}

pub(crate) fn routes(prefix: &str) -> Router<Router> {
    let user = [
        prefix,
        &realm_path(),
        SEPARATOR,
        segment::USERS,
        SEPARATOR,
        capture::USER,
        SEPARATOR,
    ]
    .concat();
    Router::new()
        .route(
            &[&user, segment::RESET_PASSWORD].concat(),
            put(reset_password),
        )
        .route(&[&user, segment::CREDENTIALS].concat(), get(credentials))
}

impl KcCredential {
    pub(crate) fn is_password(&self) -> bool {
        self.kind
            .as_deref()
            .is_none_or(|kind| kind == credential_type::PASSWORD)
    }

    /// How the native API sets this password.
    pub(crate) fn native(&self) -> Result<NativePassword, CompatError> {
        match (&self.value, &self.secret_data, &self.credential_data) {
            (Some(password), _, _) => Ok(NativePassword::Plain {
                password: password.clone(),
                temporary: self.temporary,
            }),
            (None, Some(secret), Some(credential)) => self.hashed(secret, credential),
            _ => Err(unsupported()),
        }
    }

    fn hashed(&self, secret: &str, credential: &str) -> Result<NativePassword, CompatError> {
        let secret: KcSecretData = serde_json::from_str(secret).map_err(|_| unsupported())?;
        let credential: KcCredentialData =
            serde_json::from_str(credential).map_err(|_| unsupported())?;
        let hash = KeycloakPassword {
            algorithm: credential.algorithm,
            iterations: credential.hash_iterations,
            parameters: credential.additional_parameters,
            salt: secret.salt,
            value: secret.value,
        }
        .to_phc()
        .map_err(|_| unsupported())?;
        Ok(NativePassword::Hashed {
            hash: hash.as_phc().to_owned(),
            temporary: self.temporary,
        })
    }
}

impl NativePassword {
    /// The native path segment below the user that takes this body.
    pub(crate) const fn segment(&self) -> &'static str {
        match self {
            Self::Plain { .. } => segment::PASSWORD,
            Self::Hashed { .. } => segment::PASSWORD_HASH,
        }
    }
}

fn unsupported() -> CompatError {
    CompatError::status(StatusCode::BAD_REQUEST, UNSUPPORTED_CREDENTIAL)
}

fn user(params: &BTreeMap<String, String>) -> &str {
    params.get(param::USER).map_or("", String::as_str)
}

async fn reset_password(
    Ctx(native): Ctx,
    Path(params): Path<BTreeMap<String, String>>,
    Json(body): Json<KcCredential>,
) -> Result<StatusCode, CompatError> {
    let password = body.native()?;
    native
        .empty(
            Method::PUT,
            &[segment::USERS, user(&params), password.segment()],
            Some(&password),
        )
        .await
}

async fn credentials(
    Ctx(native): Ctx,
    Path(params): Path<BTreeMap<String, String>>,
) -> Result<Json<Vec<KcCredentialMetadata>>, CompatError> {
    let listed: Vec<CredentialRepresentation> = native
        .expect(
            Method::GET,
            &[segment::USERS, user(&params), segment::CREDENTIALS],
            &[],
            None::<&()>,
        )
        .await?;
    Ok(Json(listed.into_iter().map(metadata).collect()))
}

fn metadata(credential: CredentialRepresentation) -> KcCredentialMetadata {
    KcCredentialMetadata {
        id: credential.id.to_string(),
        kind: credential_type::of(credential.kind).to_owned(),
        user_label: credential.label,
        created_date: credential.created_at.timestamp_millis(),
    }
}
