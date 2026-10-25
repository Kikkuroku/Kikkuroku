use async_trait::async_trait;
use kc_core::effective_roles;
use kc_model::vocabulary::account;
use kc_model::{ClientIdentifier, EventKind, RoleContainer, RoleName};

use super::{ActionContext, ActionEvent, ActionOutcome, RequiredActionProvider};
use crate::error::AuthResult;
use crate::form::Form;
use crate::outcome::{Message, Page};
use crate::vocabulary::{event_detail, field};

/// Deletes the user's account once they confirm; the login then ends without answering the
/// client. Applies only when the client asked for it and the user holds the `account` client's
/// `delete-account` role.
#[derive(Debug, Clone, Copy, Default)]
pub struct DeleteAccount;

#[async_trait]
impl RequiredActionProvider for DeleteAccount {
    fn initiated_by_applications(&self) -> bool {
        true
    }

    async fn challenge(&self, ctx: &ActionContext<'_>) -> AuthResult<ActionOutcome> {
        Ok(if permitted(ctx).await? {
            ActionOutcome::page(Page::DeleteAccount)
        } else {
            ActionOutcome::Skipped
        })
    }

    async fn process(&self, ctx: &ActionContext<'_>, form: &Form) -> AuthResult<ActionOutcome> {
        if !permitted(ctx).await? {
            return Ok(ActionOutcome::Skipped);
        }
        if form.get(field::DELETE) != Some(field::DELETE_CONFIRM) {
            return Ok(ActionOutcome::page(Page::DeleteAccount));
        }
        ctx.flow
            .tx
            .users()
            .delete(ctx.flow.realm.context(), ctx.user.id)
            .await?;
        Ok(ActionOutcome::Ended {
            message: Message::AccountDeleted,
            event: ActionEvent::new(EventKind::DeleteAccount)
                .with_detail(event_detail::USERNAME, ctx.user.username.as_str()),
        })
    }
}

/// Whether the client asked for the action and the user holds the role it needs.
async fn permitted(ctx: &ActionContext<'_>) -> AuthResult<bool> {
    if ctx.requested.is_none() {
        return Ok(false);
    }
    let realm = ctx.flow.realm.context();
    let tx = ctx.flow.tx;
    let (client_id, role_name) = deletion_role();
    let Some(client) = tx.clients().get_by_client_id(realm, &client_id).await? else {
        return Ok(false);
    };
    let Some(role) = tx
        .roles()
        .get_by_name(realm, RoleContainer::Client(client.id), &role_name)
        .await?
    else {
        return Ok(false);
    };
    Ok(effective_roles(tx, realm, ctx.user.id)
        .await?
        .contains(&role.id))
}

/// The client and the name of the role that lets users delete their account.
fn deletion_role() -> (ClientIdentifier, RoleName) {
    (
        account::CLIENT_ID
            .parse()
            .expect("the account client id is valid"),
        RoleName::parse(account::role::DELETE_ACCOUNT).expect("built-in role names are valid"),
    )
}
