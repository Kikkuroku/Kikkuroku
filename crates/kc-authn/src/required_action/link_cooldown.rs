use chrono::TimeDelta;
use kc_model::{SaturatingTime, SingleUseEntry, Timestamp};

use super::ActionContext;
use super::verify_email::RESEND_COOLDOWN;
use crate::error::AuthResult;
use crate::vocabulary::single_use;

/// Takes the user's turn to be sent a link of the kind `namespace` names: `false` while one
/// went out within [`RESEND_COOLDOWN`], in this login or another, on any instance.
pub(super) async fn take_turn(
    ctx: &ActionContext<'_>,
    namespace: &str,
    now: Timestamp,
) -> AuthResult<bool> {
    let cooldown = TimeDelta::from_std(RESEND_COOLDOWN).unwrap_or(TimeDelta::MAX);
    let key = [namespace, &ctx.user.id.to_string()].join(single_use::SEPARATOR);
    Ok(ctx
        .flow
        .tx
        .single_use()
        .put_if_absent(
            SingleUseEntry::new(ctx.flow.realm.context(), key, now.saturating_add(cooldown)),
            now,
        )
        .await?)
}
