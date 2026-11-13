use async_trait::async_trait;
use kc_model::{Credential, CredentialId, EventKind};

use super::elsewhere::signed_out_elsewhere;
use super::{ActionContext, ActionEvent, ActionOutcome, CredentialAction, RequiredActionProvider};
use crate::error::AuthResult;
use crate::form::Form;
use crate::outcome::Page;
use crate::vocabulary::{event_detail, field};

/// Deletes the credential the client names (`kc_action=delete-credential:{id}`) once the user
/// confirms. Applies only to a credential of the user whose kind users may remove, and only
/// when the login reached the level the browser flow checks that kind at.
#[derive(Debug, Clone, Copy, Default)]
pub struct DeleteCredential;

#[async_trait]
impl RequiredActionProvider for DeleteCredential {
    fn initiated_by_applications(&self) -> bool {
        true
    }

    fn credential_action(&self) -> Option<CredentialAction> {
        Some(CredentialAction::Removes)
    }

    async fn challenge(&self, ctx: &ActionContext<'_>) -> AuthResult<ActionOutcome> {
        Ok(removable(ctx)
            .await?
            .map_or(ActionOutcome::Skipped, |credential| confirm(&credential)))
    }

    async fn process(&self, ctx: &ActionContext<'_>, form: &Form) -> AuthResult<ActionOutcome> {
        let Some(credential) = removable(ctx).await? else {
            return Ok(ActionOutcome::Skipped);
        };
        if form.get(field::DELETE) != Some(field::DELETE_CONFIRM) {
            return Ok(confirm(&credential));
        }
        ctx.flow
            .tx
            .credentials()
            .delete(ctx.flow.realm.context(), credential.id)
            .await?;
        signed_out_elsewhere(ctx, form, removed(&credential)).await
    }
}

/// The credential the client names, when the user may remove it in this login.
async fn removable(ctx: &ActionContext<'_>) -> AuthResult<Option<Credential>> {
    let Some(id) = ctx
        .parameter()
        .and_then(|raw| raw.parse::<CredentialId>().ok())
    else {
        return Ok(None);
    };
    Ok(ctx
        .flow
        .tx
        .credentials()
        .get(ctx.flow.realm.context(), id)
        .await?
        .filter(|credential| credential.user_id == ctx.user.id)
        .filter(|credential| {
            credential.kind().removable() && ctx.standing.covers(credential.kind())
        }))
}

fn confirm(credential: &Credential) -> ActionOutcome {
    ActionOutcome::page(Page::DeleteCredential {
        kind: credential.kind(),
        label: credential.label.clone(),
    })
}

fn removed(credential: &Credential) -> ActionEvent {
    let event = ActionEvent::about_credential(EventKind::RemoveCredential, credential);
    credential.label.iter().fold(event, |event, label| {
        event.with_detail(event_detail::CREDENTIAL_LABEL, label.as_str())
    })
}
