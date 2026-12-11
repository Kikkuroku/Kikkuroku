use kc_crypto::fingerprint;
use kc_model::{Client, RealmContext, SingleUseEntry, Timestamp};
use kc_storage::TenantTransaction;

use super::form::Unpacked;
use super::object::{RequestObjectContext, opened};
use crate::error::{OAuthResult, Reason};
use crate::params::Params;
use crate::single_use;
use crate::vocabulary::request_object::REPLAYED;
use crate::vocabulary::single_use::REQUEST_OBJECT;

/// What makes a request object usable once: its `jti`, until it expires.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Once {
    pub(super) jti: String,
    pub(super) expires_at: Timestamp,
}

/// [`unpacked`](super::unpacked), taking the request object once: one that names a `jti` is
/// remembered for its client until it expires, in the storage every instance shares, and
/// refused when it comes again. An object without a `jti` is not remembered.
pub(super) async fn unpacked_once(
    tx: &dyn TenantTransaction,
    realm: RealmContext,
    ctx: &RequestObjectContext<'_>,
    client: &Client,
    params: &Params,
) -> OAuthResult<Unpacked> {
    let (unpacked, once) = opened(ctx, client, params).await?;
    let Some(once) = once else {
        return Ok(unpacked);
    };
    let entry = SingleUseEntry::new(
        realm,
        single_use::key(
            REQUEST_OBJECT,
            &[&client.id.to_string(), &fingerprint(once.jti.as_bytes())],
        ),
        once.expires_at,
    );
    if tx.single_use().put_if_absent(entry, ctx.now).await? {
        Ok(unpacked)
    } else {
        Err(Reason::InvalidRequestObject(REPLAYED).into())
    }
}
