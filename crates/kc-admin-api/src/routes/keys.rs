use axum::Json;
use axum::http::StatusCode;
use futures::{TryStreamExt, stream};
use kc_core::{Rotation, active_keys_lost, imported_key, new_key, priority_above, rotation};
use kc_crypto::CryptoErrorKind;
use kc_model::{AdminResource, KeyStatus, RealmKey, RealmKeyAlgorithm, RealmKeyId};
use serde::Deserialize;

use super::realm_route;
use crate::api::{Api, Doc, get, post, put};
use crate::error::AdminError;
use crate::extract::{Body, Ids};
use crate::representation::{
    KeyChange, KeyImport, KeyRepresentation, KeyRotation, NewKey, unusable,
};
use crate::request::{AdminRequest, AdministerRealm, Change, ViewRealm};
use crate::violation::Refusal;
use crate::vocabulary::separator::LIST;
use crate::vocabulary::{capture, segment, tag};

#[derive(Debug, Deserialize)]
struct KeyPath {
    key: RealmKeyId,
}

pub(super) fn routes() -> Api {
    Api::new(tag::KEYS)
        .route(
            &realm_route(&[segment::KEYS]),
            get(
                list,
                Doc::new("List the realm's keys with their public parts")
                    .ok::<Vec<KeyRepresentation>>(),
            )
            .post(
                create,
                Doc::new("Generate a key")
                    .body::<NewKey>()
                    .created::<KeyRepresentation>(),
            ),
        )
        .route(
            &realm_route(&[segment::KEYS, segment::IMPORTS]),
            post(
                import,
                Doc::new("Import a key made elsewhere")
                    .body::<KeyImport>()
                    .created::<KeyRepresentation>(),
            ),
        )
        .route(
            &realm_route(&[segment::KEYS, segment::ROTATIONS]),
            post(
                rotate,
                Doc::new(
                    "Rotate an algorithm's keys: a new signing key, the previous ones passive",
                )
                .body::<KeyRotation>()
                .created::<KeyRepresentation>(),
            ),
        )
        .route(
            &realm_route(&[segment::KEYS, capture::KEY]),
            put(
                change,
                Doc::new("Change a key's status and priority")
                    .body::<KeyChange>()
                    .ok::<KeyRepresentation>(),
            )
            .delete(remove, Doc::new("Delete a key").no_content()),
        )
}

/// By priority, highest first, then newest first.
async fn list(
    request: AdminRequest<ViewRealm>,
) -> Result<Json<Vec<KeyRepresentation>>, AdminError> {
    let keys = request.tx.keys().list(request.context()).await?;
    request.close().await?;
    Ok(Json(represented(keys).await?))
}

async fn create(
    request: AdminRequest<AdministerRealm>,
    Body(body): Body<NewKey>,
) -> Result<(StatusCode, Json<KeyRepresentation>), AdminError> {
    let generated = new_key(request.context(), body.algorithm, request.now).await?;
    Box::pin(added(request, generated, body.priority, body.status)).await
}

/// Refused when the material does not parse, does not fit the algorithm, or comes with the
/// certificate of another key.
async fn import(
    request: AdminRequest<AdministerRealm>,
    Body(body): Body<KeyImport>,
) -> Result<(StatusCode, Json<KeyRepresentation>), AdminError> {
    let material = body.material.decoded()?;
    let imported = imported_key(request.context(), body.algorithm, material, request.now)
        .await
        .map_err(|error| match error.kind() {
            CryptoErrorKind::Internal => AdminError::from(error),
            _ => unusable(error),
        })?;
    Box::pin(added(request, imported, body.priority, body.status)).await
}

/// Stores `key` with `status`, at `priority` or above every key of its algorithm.
async fn added(
    request: AdminRequest<AdministerRealm>,
    key: RealmKey,
    priority: Option<i32>,
    status: KeyStatus,
) -> Result<(StatusCode, Json<KeyRepresentation>), AdminError> {
    let existing = request.tx.keys().list(request.context()).await?;
    let priority = priority.unwrap_or_else(|| priority_above(&existing, key.algorithm));
    let key = key.with_status(status).with_priority(priority);
    let created = request.tx.keys().create(key).await?;
    let representation = representation(created).await?;
    let change = Change::create(AdminResource::RealmKey, &key_path(representation.id));
    request
        .commit([change.with_representation(&representation)])
        .await?;
    Ok((StatusCode::CREATED, Json(representation)))
}

/// A new key above every key of the algorithm; the algorithm's other active keys become
/// passive and keep verifying what they signed, or decrypting what was encrypted for them.
async fn rotate(
    request: AdminRequest<AdministerRealm>,
    Body(body): Body<KeyRotation>,
) -> Result<(StatusCode, Json<KeyRepresentation>), AdminError> {
    let existing = request.tx.keys().list(request.context()).await?;
    let generated = new_key(request.context(), body.algorithm, request.now).await?;
    let Rotation { created, retired } = rotation(&existing, generated);
    let created = request.tx.keys().create(created).await?;
    let retired_ids: Vec<RealmKeyId> = retired.iter().map(|key| key.id).collect();
    stream::iter(retired.into_iter().map(Ok))
        .try_for_each(|key| async { request.tx.keys().update(key).await.map(drop) })
        .await?;
    let representation = representation(created).await?;
    let changes = [
        Change::create(AdminResource::RealmKey, &key_path(representation.id))
            .with_representation(&representation),
    ]
    .into_iter()
    .chain(
        retired_ids
            .into_iter()
            .map(|id| Change::update(AdminResource::RealmKey, &key_path(id))),
    );
    request.commit(changes.collect::<Vec<_>>()).await?;
    Ok((StatusCode::CREATED, Json(representation)))
}

/// Refused when an algorithm would be left without an active key.
async fn change(
    request: AdminRequest<AdministerRealm>,
    Ids(path): Ids<KeyPath>,
    Body(body): Body<KeyChange>,
) -> Result<Json<KeyRepresentation>, AdminError> {
    let existing = request.tx.keys().list(request.context()).await?;
    let key = find(&existing, path.key)?
        .clone()
        .with_status(body.status)
        .with_priority(body.priority);
    let after: Vec<RealmKey> = existing
        .iter()
        .map(|candidate| {
            if candidate.id == key.id {
                key.clone()
            } else {
                candidate.clone()
            }
        })
        .collect();
    keeps_signers(&existing, &after)?;
    let updated = request.tx.keys().update(key).await?;
    let representation = representation(updated).await?;
    let change = Change::update(AdminResource::RealmKey, &key_path(representation.id))
        .with_representation(&representation);
    request.commit([change]).await?;
    Ok(Json(representation))
}

/// Refused when an algorithm would be left without an active key.
async fn remove(
    request: AdminRequest<AdministerRealm>,
    Ids(path): Ids<KeyPath>,
) -> Result<StatusCode, AdminError> {
    let existing = request.tx.keys().list(request.context()).await?;
    find(&existing, path.key)?;
    let after: Vec<RealmKey> = existing
        .iter()
        .filter(|candidate| candidate.id != path.key)
        .cloned()
        .collect();
    keeps_signers(&existing, &after)?;
    request
        .tx
        .keys()
        .delete(request.context(), path.key)
        .await?;
    let change = Change::delete(AdminResource::RealmKey, &key_path(path.key));
    request.commit([change]).await?;
    Ok(StatusCode::NO_CONTENT)
}

fn find(keys: &[RealmKey], id: RealmKeyId) -> Result<&RealmKey, AdminError> {
    keys.iter()
        .find(|key| key.id == id)
        .ok_or_else(AdminError::not_found)
}

fn keeps_signers(before: &[RealmKey], after: &[RealmKey]) -> Result<(), AdminError> {
    let lost: Vec<String> = active_keys_lost(before, after)
        .into_iter()
        .map(algorithm_name)
        .collect();
    if lost.is_empty() {
        Ok(())
    } else {
        Err(AdminError::conflict(&Refusal::LastSigner {
            algorithms: lost.join(LIST),
        }))
    }
}

fn algorithm_name(algorithm: RealmKeyAlgorithm) -> String {
    serde_json::to_value(algorithm)
        .ok()
        .and_then(|name| name.as_str().map(str::to_owned))
        .unwrap_or_default()
}

/// Parsing keys for their public parts is CPU-bound and runs on the blocking thread pool.
async fn represented(keys: Vec<RealmKey>) -> Result<Vec<KeyRepresentation>, AdminError> {
    tokio::task::spawn_blocking(move || keys.iter().map(KeyRepresentation::of).collect())
        .await
        .map_err(|_| AdminError::internal())
}

async fn representation(key: RealmKey) -> Result<KeyRepresentation, AdminError> {
    represented(vec![key])
        .await?
        .into_iter()
        .next()
        .ok_or_else(AdminError::internal)
}

fn key_path(id: RealmKeyId) -> [String; 2] {
    [segment::KEYS.to_owned(), id.to_string()]
}
