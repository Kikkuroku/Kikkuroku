use async_trait::async_trait;
use kc_crypto::{generate_recovery_codes, hash_recovery_code};
use kc_model::{
    Credential, CredentialData, CredentialId, CredentialKind, EventKind, RequiredAction,
    SecretHash, SecretMap, StringMap,
};

use super::elsewhere::signed_out_elsewhere;
use super::{ActionContext, ActionEvent, ActionOutcome, CredentialAction, RequiredActionProvider};
use crate::error::AuthResult;
use crate::form::Form;
use crate::outcome::{Message, Page};
use crate::vocabulary::{CONFIG_LIST_SEPARATOR, action_config, field, note};

/// Codes generated at a time.
const RECOVERY_CODE_COUNT: usize = 12;
/// Fewer unused codes than this are running low.
pub const DEFAULT_WARNING_THRESHOLD: usize = 4;

/// Shows a new set of recovery codes once and stores their hashes when the user confirms
/// having saved them; the new set replaces any earlier one. Only the hashes are kept in the
/// session, so the codes cannot be shown again: a page shown again has new codes.
#[derive(Debug, Clone, Copy, Default)]
pub struct ConfigureRecoveryCodes;

impl ConfigureRecoveryCodes {
    /// `action`'s `warning_threshold`, else [`DEFAULT_WARNING_THRESHOLD`].
    pub fn warning_threshold(action: &RequiredAction) -> usize {
        action
            .config
            .get(action_config::WARNING_THRESHOLD)
            .and_then(|raw| raw.trim().parse().ok())
            .unwrap_or(DEFAULT_WARNING_THRESHOLD)
    }
}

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
        signed_out_elsewhere(
            ctx,
            form,
            ActionEvent::about_credential(EventKind::UpdateCredential, &stored),
        )
        .await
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
        secret_notes: SecretMap::new(),
        notifications: Vec::new(),
        events: Vec::new(),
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

#[cfg(test)]
mod tests {
    use kc_model::vocabulary::required_action::CONFIGURE_RECOVERY_CODES;
    use kc_model::{Alias, ProviderId, RealmId, RequiredActionId, TenantContext, TenantId};

    use super::*;

    const LOW: &str = "2";
    const NOT_A_NUMBER: &str = "few";

    fn action(threshold: Option<&str>) -> RequiredAction {
        let action = RequiredAction::new(
            RequiredActionId::generate(),
            TenantContext::new(TenantId::generate()).realm(RealmId::generate()),
            Alias::parse(CONFIGURE_RECOVERY_CODES).unwrap(),
            CONFIGURE_RECOVERY_CODES,
            ProviderId::parse(CONFIGURE_RECOVERY_CODES).unwrap(),
        );
        RequiredAction {
            config: threshold
                .map(|value| {
                    (
                        action_config::WARNING_THRESHOLD.to_owned(),
                        value.to_owned(),
                    )
                })
                .into_iter()
                .collect(),
            ..action
        }
    }

    #[test]
    fn the_warning_threshold_is_configured_or_the_default() {
        assert_eq!(
            ConfigureRecoveryCodes::warning_threshold(&action(Some(LOW))),
            2
        );
        assert_eq!(
            ConfigureRecoveryCodes::warning_threshold(&action(None)),
            DEFAULT_WARNING_THRESHOLD
        );
        assert_eq!(
            ConfigureRecoveryCodes::warning_threshold(&action(Some(NOT_A_NUMBER))),
            DEFAULT_WARNING_THRESHOLD
        );
    }
}
