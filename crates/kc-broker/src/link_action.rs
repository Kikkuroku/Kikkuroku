use std::sync::Arc;

use async_trait::async_trait;
use kc_authn::{
    ActionContext, ActionOutcome, AuthResult, Form, Redirect, RequiredActionProvider,
    RequiredActions,
};
use kc_model::vocabulary::required_action;
use kc_model::{Alias, AuthenticationSession, IdentityProvider, ProviderId};

use crate::vocabulary::note;

/// Links an identity of the provider the client names (`kc_action=idp-link:alias`) to the
/// signed-in user's account: the browser signs in at the provider, and the identity it vouches
/// for is linked once it is back. Only clients ask for it; an account linked to the provider
/// already is done, and an unknown or disabled provider or a refused link does not apply.
#[derive(Debug, Clone, Copy, Default)]
pub struct LinkIdentityProvider;

#[async_trait]
impl RequiredActionProvider for LinkIdentityProvider {
    fn initiated_by_applications(&self) -> bool {
        true
    }

    async fn challenge(&self, ctx: &ActionContext<'_>) -> AuthResult<ActionOutcome> {
        let Some(alias) = ctx.parameter().and_then(|alias| Alias::parse(alias).ok()) else {
            return Ok(ActionOutcome::Skipped);
        };
        match link_outcome(ctx.session, &alias) {
            Some(true) => return Ok(ActionOutcome::Completed),
            Some(false) => return Ok(ActionOutcome::Skipped),
            None => {}
        }
        let realm = ctx.flow.realm.context();
        let enabled = ctx
            .flow
            .tx
            .identity_providers()
            .get_by_alias(realm, &alias)
            .await?
            .is_some_and(|provider: IdentityProvider| provider.enabled);
        if !enabled {
            return Ok(ActionOutcome::Skipped);
        }
        let linked = ctx
            .flow
            .tx
            .federated_identities()
            .get(realm, ctx.user.id, &alias)
            .await?
            .is_some();
        Ok(if linked {
            ActionOutcome::Completed
        } else {
            ActionOutcome::Redirect(Redirect::IdentityProvider(alias))
        })
    }

    async fn process(&self, ctx: &ActionContext<'_>, _: &Form) -> AuthResult<ActionOutcome> {
        self.challenge(ctx).await
    }
}

/// Whether linking the identity of `provider` at the client's request succeeded, once the
/// browser came back from it.
fn link_outcome(session: &AuthenticationSession, provider: &Alias) -> Option<bool> {
    let noted = |key: &str| session.notes.get(key) == Some(&provider.to_string());
    if noted(note::LINKED) {
        Some(true)
    } else if noted(note::LINK_REFUSED) {
        Some(false)
    } else {
        None
    }
}

/// `actions` with `idp-link`.
#[expect(clippy::missing_panics_doc, reason = "built-in provider ids are valid")]
pub fn with_link_action(actions: RequiredActions) -> RequiredActions {
    actions.with(
        ProviderId::parse(required_action::IDP_LINK).expect("built-in provider ids are valid"),
        Arc::new(LinkIdentityProvider),
    )
}
