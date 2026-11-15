use async_trait::async_trait;
use kc_model::{GrantType, SingleUseEntry};

use super::super::pipeline::{approved_tokens, pending_answer};
use super::super::{Grant, GrantContext};
use crate::error::{OAuthResult, Reason};
use crate::issue::TokenResponse;
use crate::params::Params;
use crate::restriction::AudienceRestriction;
use crate::vocabulary::{param, single_use as namespace};

use super::{DeviceStatus, PendingDevice, device_key, record_of};

/// Polling with a device code (RFC 8628 section 3.4): pending until the user decides, then
/// tokens of the approving session once.
#[derive(Debug, Clone, Copy, Default)]
pub struct DeviceCodeGrant;

#[async_trait]
impl Grant for DeviceCodeGrant {
    fn grant_type(&self) -> GrantType {
        GrantType::DeviceCode
    }

    async fn exchange(
        &self,
        ctx: &GrantContext<'_>,
        params: &Params,
    ) -> OAuthResult<TokenResponse> {
        let now = ctx.issuer.now;
        let context = ctx.realm.context();
        let key = device_key(params.require(param::DEVICE_CODE)?);
        let entry = ctx
            .tx
            .single_use()
            .take(context, &key, now)
            .await?
            .ok_or(Reason::ExpiredDeviceCode)?;
        let record = record_of(&entry).ok_or(Reason::ExpiredDeviceCode)?;
        if record.client_id != ctx.client.id {
            return Err(Reason::DeviceClientMismatch.into());
        }
        match record.status {
            DeviceStatus::Pending => Err(pending(ctx, entry, record).await?.into()),
            DeviceStatus::Denied => Err(Reason::AccessDenied.into()),
            DeviceStatus::Approved { user_session_id } => {
                let granted = AudienceRestriction::of_resources(record.resources);
                approved_tokens(
                    ctx,
                    params,
                    user_session_id,
                    record.scope.as_deref(),
                    granted,
                )
                .await
            }
        }
    }
}

/// Records the poll of a pending device and tells whether it came too early.
pub(super) async fn pending(
    ctx: &GrantContext<'_>,
    entry: SingleUseEntry,
    record: PendingDevice,
) -> OAuthResult<Reason> {
    let now = ctx.issuer.now;
    let answer = pending_answer(
        record.polled_at,
        ctx.realm.oauth.device.polling_interval,
        now,
    )?;
    let polled = PendingDevice {
        polled_at: Some(now),
        ..record
    };
    let value = serde_json::to_string(&polled).map_err(|_| Reason::Internal)?;
    ctx.tx
        .single_use()
        .put_if_absent(entry.with(namespace::RECORD, value), now)
        .await?;
    Ok(answer)
}
