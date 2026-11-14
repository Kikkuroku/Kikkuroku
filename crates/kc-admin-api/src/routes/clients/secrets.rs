use axum::Json;
use chrono::TimeDelta;
use kc_crypto::generate_secret;
use kc_model::validation::Refused;
use kc_model::{AdminResource, ClientAuthentication, ClientSecret, SaturatingTime, StoredSecret};

use crate::error::AdminError;
use crate::extract::{Ids, Params};
use crate::representation::ClientSecretResponse;
use crate::request::{AdminRequest, Change, ManageClient};
use crate::violation::Refusal;
use crate::vocabulary::limit::MAX_SECRET_GRACE;
use crate::vocabulary::{field, segment};

use super::checks::by_policies;
use super::{ClientPath, Rotation, find};

/// Replaces the client's secret; the new one is returned once. With a grace period the
/// replaced secret keeps working until it ends. The realm's client policies set the new
/// secret's expiry.
pub(super) async fn rotate_secret(
    request: AdminRequest<ManageClient>,
    Ids(path): Ids<ClientPath>,
    Params(rotation): Params<Rotation>,
) -> Result<Json<ClientSecretResponse>, AdminError> {
    let existing = find(&request, path.client).await?;
    let ClientAuthentication::ClientSecret(current) = existing.authentication.clone() else {
        return Err(AdminError::conflict(&Refusal::SecretRequired));
    };
    let grace = rotation
        .grace_period_seconds
        .filter(|seconds| *seconds > 0)
        .map(std::time::Duration::from_secs)
        .map(|grace| {
            (grace <= MAX_SECRET_GRACE)
                .then(|| TimeDelta::from_std(grace).ok())
                .flatten()
                .ok_or_else(|| {
                    AdminError::validation(vec![Refused::new(
                        field::GRACE_PERIOD,
                        Refusal::TooLongLifespan,
                    )])
                })
        })
        .transpose()?;
    let (secret, hash) = generate_secret()?;
    let next = StoredSecret {
        hash: hash.clone(),
        expires_at: None,
    };
    let rotated = match grace {
        Some(grace) => current.rotate(next, request.now.saturating_add(grace)),
        None => ClientSecret::new(next),
    };
    let configured = by_policies(
        &request,
        existing.with_authentication(ClientAuthentication::ClientSecret(rotated)),
        &hash,
    )
    .await?;
    let client = request.tx.clients().update(configured).await?;
    let (secret_expires_at, previous_secret_expires_at) = match &client.authentication {
        ClientAuthentication::ClientSecret(stored) => (
            stored.current.expires_at,
            stored.previous.as_ref().and_then(|p| p.expires_at),
        ),
        _ => (None, None),
    };
    let id = client.id.to_string();
    let change = Change::action(
        AdminResource::Client,
        &[segment::CLIENTS, &id, segment::SECRET],
    );
    request.commit([change]).await?;
    Ok(Json(ClientSecretResponse {
        secret,
        secret_expires_at,
        previous_secret_expires_at,
    }))
}
