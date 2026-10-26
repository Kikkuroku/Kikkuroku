use async_trait::async_trait;
use kc_crypto::{generate_recovery_codes, hash_recovery_code};
use kc_model::{
    Credential, CredentialData, CredentialId, CredentialKind, EventKind, SecretHash, StringMap,
};

use super::{ActionContext, ActionEvent, ActionOutcome, CredentialAction, RequiredActionProvider};
use crate::error::AuthResult;
use crate::form::Form;
use crate::outcome::{Message, Page};
use crate::vocabulary::{CONFIG_LIST_SEPARATOR, field, note};

/// Codes generated at a time.
const RECOVERY_CODE_COUNT: usize = 12;

/// Shows a new set of recovery codes once and stores their hashes when the user confirms
/// having saved them; the new set replaces any earlier one. Only the hashes are kept in the
/// session, so the codes cannot be shown again: a page shown again has new codes.
#[derive(Debug, Clone, Copy, Default)]
pub struct ConfigureRecoveryCodes;

#[async_trait]
impl RequiredActionProvider for ConfigureRecoveryCodes {
    fn initiated_by_applications(&self) -> bool {
        true
    }

    fn credential_action(&self) -> Option<CredentialAction> {
        Some(CredentialAction::SetsUp(CredentialKind::RecoveryCodes))
    }

    async fn challenge(&self, _: &ActionContext<'_>) -> AuthResult<ActionOutcome> {
        offer(None)
    }

    async fn process(&self, ctx: &ActionContext<'_>, form: &Form) -> AuthResult<ActionOutcome> {
        let Some(codes) = shown(ctx) else {
            return offer(None);
        };
        if form.get(field::RECOVERY_CODES_SAVED) != Some(field::CHECKED) {
            return offer(Some(Message::RecoveryCodesNotSaved));
        }
        let flow = ctx.flow;
        let realm = flow.realm.context();
        let credentials = flow.tx.credentials();
        let existing = credentials
            .list_for_user(realm, ctx.user.id)
            .await?
            .into_iter()
            .find(|credential| matches!(credential.data, CredentialData::RecoveryCodes(_)));
        let data = CredentialData::RecoveryCodes(codes);
        let stored = match existing {
            Some(credential) => {
                credentials
                    .update(Credential { data, ..credential })
                    .await?
            }
            None => {
                credentials
                    .create(Credential::new(
                        CredentialId::generate(),
                        realm,
                        ctx.user.id,
                        data,
                        flow.request.now,
                    ))
                    .await?
            }
        };
        Ok(ActionOutcome::CompletedWith(ActionEvent::about_credential(
            EventKind::UpdateCredential,
            &stored,
        )))
    }
}

fn offer(message: Option<Message>) -> AuthResult<ActionOutcome> {
    let codes = generate_recovery_codes(RECOVERY_CODE_COUNT)?;
    let hashes = codes
        .iter()
        .map(|code| hash_recovery_code(code.expose()).as_phc().to_owned())
        .collect::<Vec<_>>()
        .join(CONFIG_LIST_SEPARATOR);
    Ok(ActionOutcome::Challenge {
        page: Page::ConfigureRecoveryCodes { codes, message },
        notes: StringMap::from([(note::RECOVERY_CODES.to_owned(), hashes)]),
        notifications: Vec::new(),
    })
}

/// The hashes of the codes the page showed.
fn shown(ctx: &ActionContext<'_>) -> Option<Vec<SecretHash>> {
    ctx.session
        .notes
        .get(note::RECOVERY_CODES)?
        .split(CONFIG_LIST_SEPARATOR)
        .map(|hash| SecretHash::from_phc(hash).ok())
        .collect()
}
