use std::collections::{BTreeMap, BTreeSet};

use axum::extract::{OriginalUri, Path, Query, State};
use axum::http::header::LOCATION;
use axum::http::{HeaderMap, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, put};
use axum::{Json, Router};
use futures::{TryStreamExt, stream};
use kc_admin_api::representation::{
    Count, GroupRepresentation, UserOriginRepresentation, UserRepresentation,
};
use kc_admin_api::transfer::{
    HashedPassword, PasswordDocument, PlainPassword, RoleRefs, UserDocument,
};
use kc_model::{Alias, Attributes, Secret, SecretHash, Username};
use serde::{Deserialize, Serialize};

use crate::credentials::{KcCredential, NativePassword};
use crate::error::CompatError;
use crate::groups::KcGroup;
use crate::native::Native;
use crate::vocabulary;
use crate::vocabulary::{DEFAULT_MAX_RESULTS, SEPARATOR, capture, param, segment};

const UNKNOWN_ACTION: &str = "unknown required action";
const INVALID_USERNAME: &str = "a user needs a valid username";

/// Keycloak's `UserRepresentation`, as far as applications use it. Unknown members are ignored.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct KcUser {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    email: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    first_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    last_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    enabled: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    email_verified: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    attributes: Option<Attributes>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    required_actions: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    created_timestamp: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    federation_link: Option<String>,
    /// Only when asked for with `userProfileMetadata=true`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    user_profile_metadata: Option<serde_json::Value>,
    /// Group paths to join; only on creation.
    #[serde(default, skip_serializing)]
    groups: Vec<String>,
    /// Only on creation.
    #[serde(default, skip_serializing)]
    credentials: Vec<KcCredential>,
}

#[derive(Debug, Deserialize)]
struct RealmPath {
    realm: String,
}

#[derive(Debug, Deserialize)]
struct UserPath {
    realm: String,
    user: String,
}

#[derive(Debug, Deserialize)]
struct MembershipPath {
    realm: String,
    user: String,
    group: String,
}

pub(crate) fn routes(prefix: &str) -> Router<Router> {
    let users = |rest: &[&str]| {
        [prefix, &realm_path(), SEPARATOR, segment::USERS]
            .into_iter()
            .chain(rest.iter().flat_map(|part| [SEPARATOR, part]))
            .collect::<String>()
    };
    Router::new()
        .route(&users(&[]), get(list).post(create))
        .route(&users(&[segment::COUNT]), get(count))
        .route(
            &users(&[capture::USER]),
            get(read).put(update).delete(remove),
        )
        .route(&users(&[capture::USER, segment::GROUPS]), get(groups))
        .route(
            &users(&[capture::USER, segment::GROUPS, capture::GROUP]),
            put(join).delete(leave),
        )
}

/// `/admin/realms/{realm}`.
pub(crate) fn realm_path() -> String {
    [
        SEPARATOR,
        segment::ADMIN,
        SEPARATOR,
        segment::REALMS,
        SEPARATOR,
        capture::REALM,
    ]
    .concat()
}

/// The native filters and page of a Keycloak user query.
fn user_query(query: &BTreeMap<String, String>) -> (Vec<(&'static str, String)>, u32, Option<u32>) {
    let filters = param::USER_FILTERS
        .into_iter()
        .filter_map(|name| query.get(name).map(|value| (name, value.clone())))
        .collect();
    let first = query
        .get(param::FIRST)
        .and_then(|first| first.parse().ok())
        .unwrap_or_default();
    let max = query
        .get(param::MAX)
        .map_or(Some(DEFAULT_MAX_RESULTS), |max| max.parse().ok());
    (filters, first, max)
}

async fn list(
    State(router): State<Router>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    Path(path): Path<RealmPath>,
    Query(query): Query<BTreeMap<String, String>>,
) -> Result<Json<Vec<KcUser>>, CompatError> {
    let native = Native::new(router, &uri, &headers, &path.realm);
    let (filters, first, max) = user_query(&query);
    let users: Vec<UserRepresentation> = native
        .collect(&[segment::USERS], &filters, first, max)
        .await?;
    Ok(Json(users.into_iter().map(KcUser::from).collect()))
}

async fn count(
    State(router): State<Router>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    Path(path): Path<RealmPath>,
    Query(query): Query<BTreeMap<String, String>>,
) -> Result<Json<u64>, CompatError> {
    let native = Native::new(router, &uri, &headers, &path.realm);
    let (filters, _, _) = user_query(&query);
    let counted: Count = native
        .expect(
            Method::GET,
            &[segment::USERS, segment::COUNT],
            &filters,
            None::<&()>,
        )
        .await?;
    Ok(Json(counted.count))
}

async fn read(
    State(router): State<Router>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    Path(path): Path<UserPath>,
    Query(query): Query<BTreeMap<String, String>>,
) -> Result<Json<KcUser>, CompatError> {
    let native = Native::new(router, &uri, &headers, &path.realm);
    let user: UserRepresentation = native
        .expect(Method::GET, &[segment::USERS, &path.user], &[], None::<&()>)
        .await?;
    let wants_metadata = query
        .get(vocabulary::profile::METADATA_PARAM)
        .is_some_and(|value| value == vocabulary::attribute::TRUE);
    let user_profile_metadata = if wants_metadata {
        Some(crate::profile::metadata(&native, &path.user).await?)
    } else {
        None
    };
    Ok(Json(KcUser {
        user_profile_metadata,
        ..user.into()
    }))
}

/// Creates the user, then sets its password and joins its groups; when a later step fails, the
/// user is deleted again.
async fn create(
    State(router): State<Router>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    Path(path): Path<RealmPath>,
    Json(body): Json<KcUser>,
) -> Result<Response, CompatError> {
    let native = Native::new(router, &uri, &headers, &path.realm);
    let id = create_user(&native, body).await?;
    Ok((
        StatusCode::CREATED,
        [(LOCATION, native.location(&[segment::USERS, &id]))],
    )
        .into_response())
}

/// Creates the user `body` describes, then sets its password and joins its groups; when a later
/// step fails, the user is deleted again. The new user's id.
pub(crate) async fn create_user(native: &Native, body: KcUser) -> Result<String, CompatError> {
    let password = body.password()?;
    let groups = body.groups.clone();
    let created: UserRepresentation = native
        .expect(
            Method::POST,
            &[segment::USERS],
            &[],
            Some(&body.into_native()?),
        )
        .await?;
    let id = created.id.map(|id| id.to_string()).unwrap_or_default();
    if let Err(err) = complete(native, &id, password, &groups).await {
        native
            .call(Method::DELETE, &[segment::USERS, &id], &[], None::<&()>)
            .await?;
        return Err(err);
    }
    Ok(id)
}

async fn complete(
    native: &Native,
    id: &str,
    password: Option<NativePassword>,
    groups: &[String],
) -> Result<(), CompatError> {
    if let Some(password) = password {
        native
            .empty(
                Method::PUT,
                &[segment::USERS, id, password.segment()],
                Some(&password),
            )
            .await?;
    }
    stream::iter(groups.iter().map(Ok))
        .try_for_each(|group: &String| join_group(native, id, group))
        .await
}

/// Adds `user` to the group at the Keycloak path `group`.
async fn join_group(native: &Native, user: &str, group: &str) -> Result<(), CompatError> {
    let found: GroupRepresentation = native
        .expect(
            Method::GET,
            &[segment::GROUP_BY_PATH, group.trim_start_matches(SEPARATOR)],
            &[],
            None::<&()>,
        )
        .await?;
    let group_id = found.id.map(|id| id.to_string()).unwrap_or_default();
    native
        .empty(
            Method::PUT,
            &[segment::USERS, user, segment::GROUPS, &group_id],
            None::<&()>,
        )
        .await
        .map(|_| ())
}

/// Keycloak's partial update: members left out keep their values, an empty string clears a
/// text member, and `attributes` replaces every attribute.
async fn update(
    State(router): State<Router>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    Path(path): Path<UserPath>,
    Json(body): Json<KcUser>,
) -> Result<StatusCode, CompatError> {
    let native = Native::new(router, &uri, &headers, &path.realm);
    let user = [segment::USERS, path.user.as_str()];
    let read = native.read::<UserRepresentation>(&user).await?;
    let merged = body.merged_into(read.value)?;
    native
        .replace(&user, &merged, read.version.as_ref())
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn remove(
    State(router): State<Router>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    Path(path): Path<UserPath>,
) -> Result<StatusCode, CompatError> {
    let native = Native::new(router, &uri, &headers, &path.realm);
    native
        .empty(Method::DELETE, &[segment::USERS, &path.user], None::<&()>)
        .await
}

async fn groups(
    State(router): State<Router>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    Path(path): Path<UserPath>,
) -> Result<Json<Vec<KcGroup>>, CompatError> {
    let native = Native::new(router, &uri, &headers, &path.realm);
    let groups: Vec<GroupRepresentation> = native
        .expect(
            Method::GET,
            &[segment::USERS, &path.user, segment::GROUPS],
            &[],
            None::<&()>,
        )
        .await?;
    Ok(Json(groups.into_iter().map(KcGroup::from).collect()))
}

async fn join(
    State(router): State<Router>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    Path(path): Path<MembershipPath>,
) -> Result<StatusCode, CompatError> {
    membership(router, &uri, &headers, &path, Method::PUT).await
}

async fn leave(
    State(router): State<Router>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    Path(path): Path<MembershipPath>,
) -> Result<StatusCode, CompatError> {
    membership(router, &uri, &headers, &path, Method::DELETE).await
}

async fn membership(
    router: Router,
    uri: &axum::http::Uri,
    headers: &HeaderMap,
    path: &MembershipPath,
    method: Method,
) -> Result<StatusCode, CompatError> {
    let native = Native::new(router, uri, headers, &path.realm);
    native
        .empty(
            method,
            &[segment::USERS, &path.user, segment::GROUPS, &path.group],
            None::<&()>,
        )
        .await
}

impl From<UserRepresentation> for KcUser {
    fn from(user: UserRepresentation) -> Self {
        Self {
            id: user.id.map(|id| id.to_string()),
            username: user.username,
            email: user.email,
            first_name: user.first_name,
            last_name: user.last_name,
            enabled: Some(user.enabled),
            email_verified: Some(user.email_verified),
            attributes: Some(user.attributes),
            required_actions: Some(
                user.required_actions
                    .iter()
                    .map(ToString::to_string)
                    .collect(),
            ),
            created_timestamp: user.created_at.map(|at| at.timestamp_millis()),
            user_profile_metadata: None,
            federation_link: federation_link(user.origin.as_ref()),
            groups: Vec::new(),
            credentials: Vec::new(),
        }
    }
}

fn federation_link(origin: Option<&UserOriginRepresentation>) -> Option<String> {
    match origin {
        Some(UserOriginRepresentation::Federated { component, .. }) => Some(component.to_string()),
        _ => None,
    }
}

/// An updated text member: an empty update clears it, no update keeps `current`.
fn updated_text(update: Option<String>, current: Option<String>) -> Option<String> {
    update.map_or(current, |value| {
        Some(value).filter(|value| !value.is_empty())
    })
}

/// `replacement`, with every attribute of `current` it leaves out cleared.
fn replaced_attributes(current: &Attributes, replacement: Attributes) -> Attributes {
    let cleared: Attributes = current
        .keys()
        .filter(|name| !replacement.contains_key(*name))
        .map(|name| (name.clone(), Vec::new()))
        .collect();
    cleared.into_iter().chain(replacement).collect()
}

impl KcUser {
    /// The password a new user starts with, when the body sets one.
    fn password(&self) -> Result<Option<NativePassword>, CompatError> {
        self.credentials
            .iter()
            .find(|credential| credential.is_password())
            .map(KcCredential::native)
            .transpose()
    }

    fn required_actions(actions: &[String]) -> Result<BTreeSet<Alias>, CompatError> {
        actions
            .iter()
            .map(|action| {
                Alias::parse(action)
                    .map_err(|_| CompatError::status(StatusCode::BAD_REQUEST, UNKNOWN_ACTION))
            })
            .collect()
    }

    /// The user as a realm document holds it, with its role mappings.
    pub(crate) fn into_document(self, roles: RoleRefs) -> Result<UserDocument, CompatError> {
        let password = self.password()?.map(password_document).transpose()?;
        let groups = self.groups.iter().cloned().collect();
        let native = self.into_native()?;
        let username = native
            .username
            .as_deref()
            .and_then(|username| Username::parse(username).ok())
            .ok_or_else(|| CompatError::status(StatusCode::BAD_REQUEST, INVALID_USERNAME))?;
        Ok(UserDocument {
            username,
            email: native.email,
            email_verified: native.email_verified,
            first_name: native.first_name,
            last_name: native.last_name,
            enabled: native.enabled,
            attributes: native.attributes,
            required_actions: native.required_actions,
            password,
            roles,
            groups,
            federated_identities: BTreeMap::new(),
            consents: BTreeMap::new(),
            organizations: BTreeMap::new(),
        })
    }

    /// The native representation of a new user.
    fn into_native(self) -> Result<UserRepresentation, CompatError> {
        Ok(UserRepresentation {
            id: None,
            username: self.username,
            email: self.email.filter(|email| !email.is_empty()),
            email_verified: self.email_verified.unwrap_or_default(),
            first_name: self.first_name.filter(|name| !name.is_empty()),
            last_name: self.last_name.filter(|name| !name.is_empty()),
            enabled: self.enabled.unwrap_or(true),
            attributes: self.attributes.unwrap_or_default(),
            required_actions: Self::required_actions(&self.required_actions.unwrap_or_default())?,
            origin: None,
            created_at: None,
        })
    }

    /// `current` with the members this update names.
    fn merged_into(self, current: UserRepresentation) -> Result<UserRepresentation, CompatError> {
        let attributes = match self.attributes {
            Some(replacement) => replaced_attributes(&current.attributes, replacement),
            None => current.attributes,
        };
        let required_actions = self
            .required_actions
            .map(|actions| Self::required_actions(&actions))
            .transpose()?
            .unwrap_or(current.required_actions);
        Ok(UserRepresentation {
            username: self.username.or(current.username),
            email: updated_text(self.email, current.email),
            first_name: updated_text(self.first_name, current.first_name),
            last_name: updated_text(self.last_name, current.last_name),
            enabled: self.enabled.unwrap_or(current.enabled),
            email_verified: self.email_verified.unwrap_or(current.email_verified),
            attributes,
            required_actions,
            ..current
        })
    }
}

fn password_document(password: NativePassword) -> Result<PasswordDocument, CompatError> {
    match password {
        NativePassword::Plain {
            password,
            temporary,
        } => Ok(PasswordDocument::Plain(PlainPassword {
            value: Secret::new(password),
            temporary,
        })),
        NativePassword::Hashed { hash, temporary } => SecretHash::from_phc(hash)
            .map(|hash| PasswordDocument::Hashed(HashedPassword { hash, temporary }))
            .map_err(|err| CompatError::status(StatusCode::BAD_REQUEST, &err.to_string())),
    }
}
