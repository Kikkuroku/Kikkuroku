use std::collections::{BTreeMap, BTreeSet};

use futures::{StreamExt, TryStreamExt, stream};
use kc_model::validation::Refused;
use kc_model::{Client, ClientId, ClientIdentifier, EntityKind, Invalid};

use crate::error::AdminError;
use crate::request::AdminRequest;
use crate::vocabulary::field;

/// The enabled client with the OAuth `client_id` `id`, else a field error on `clientId`.
pub(super) async fn client_named<P>(
    request: &AdminRequest<P>,
    id: &ClientIdentifier,
) -> Result<Client, AdminError> {
    request
        .tx
        .clients()
        .get_by_client_id(request.context(), id)
        .await?
        .filter(|client| client.enabled)
        .ok_or_else(|| {
            AdminError::validation(vec![Refused::new(
                field::CLIENT_ID,
                Invalid::Unknown {
                    kind: EntityKind::Client,
                },
            )])
        })
}

/// The OAuth `client_id`s of the clients `ids` that still exist.
pub(super) async fn client_identifiers<P>(
    request: &AdminRequest<P>,
    ids: BTreeSet<ClientId>,
) -> Result<BTreeMap<ClientId, ClientIdentifier>, AdminError> {
    stream::iter(ids)
        .then(|id| async move { request.tx.clients().get(request.context(), id).await })
        .try_filter_map(
            |client| async move { Ok(client.map(|client| (client.id, client.client_id))) },
        )
        .try_collect()
        .await
        .map_err(AdminError::from)
}
