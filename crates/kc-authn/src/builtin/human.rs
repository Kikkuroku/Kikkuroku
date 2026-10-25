use std::sync::Arc;

use async_trait::async_trait;
use kc_model::vocabulary::authenticator;
use kc_model::{ProviderId, StringMap, User};

use crate::config::ConfigError;
use crate::error::AuthResult;
use crate::form::Form;
use crate::human::{Configured, HumanChecks, Widget};
use crate::outcome::{FormError, Message, Outcome, Page};
use crate::provider::{Authenticator, FormAction, Provider, Registry, StepContext};
use crate::vocabulary::field;

/// `registry` with the steps that run `checks`: `human-check` on a page of its own, e.g.
/// before the reset-credentials flow asks for a name, and `registration-human-check` on the
/// registration form.
#[must_use]
#[expect(clippy::missing_panics_doc, reason = "built-in provider ids are valid")]
pub fn with_human_checks(registry: Registry, checks: HumanChecks) -> Registry {
    let checks = Arc::new(checks);
    let id = |raw: &str| ProviderId::parse(raw).expect("built-in provider ids are valid");
    registry
        .with(
            id(authenticator::HUMAN_CHECK),
            Provider::Authenticator(Arc::new(HumanCheckStep {
                checks: Arc::clone(&checks),
            })),
        )
        .with(
            id(authenticator::REGISTRATION_HUMAN_CHECK),
            Provider::FormAction(Arc::new(HumanCheckAction { checks })),
        )
}

/// Shows the configured human check and goes on once a person answered it.
struct HumanCheckStep {
    checks: Arc<HumanChecks>,
}

#[async_trait]
impl Authenticator for HumanCheckStep {
    fn requires_user(&self) -> bool {
        false
    }

    fn check_config(&self, config: Option<&StringMap>) -> Result<(), ConfigError> {
        self.checks.configured(config).map(|_| ())
    }

    async fn authenticate(&self, ctx: &StepContext<'_>) -> AuthResult<Outcome> {
        let widget = self.checks.configured(ctx.config)?.widget();
        Ok(Outcome::page(Page::HumanCheck {
            widget: Box::new(widget),
            message: None,
        }))
    }

    async fn action(&self, ctx: &StepContext<'_>, form: &Form) -> AuthResult<Outcome> {
        let check = self.checks.configured(ctx.config)?;
        let widget = check.widget();
        if check
            .passes(form.get(&widget.field), ctx.request.ip_address)
            .await?
        {
            Ok(Outcome::Success(None))
        } else {
            Ok(Outcome::page(Page::HumanCheck {
                widget: Box::new(widget),
                message: Some(Message::HumanCheckFailed),
            }))
        }
    }
}

/// Adds the configured human check to the form it belongs to and refuses the form until a
/// person answered it.
struct HumanCheckAction {
    checks: Arc<HumanChecks>,
}

#[async_trait]
impl FormAction for HumanCheckAction {
    fn check_config(&self, config: Option<&StringMap>) -> Result<(), ConfigError> {
        self.checks.configured(config).map(|_| ())
    }

    fn human_check(&self, config: Option<&StringMap>) -> Option<Widget> {
        self.checks.configured(config).ok().map(Configured::widget)
    }

    async fn validate(&self, ctx: &StepContext<'_>, form: &Form) -> AuthResult<Vec<FormError>> {
        let check = self.checks.configured(ctx.config)?;
        let answer = form.get(&check.widget().field);
        Ok(if check.passes(answer, ctx.request.ip_address).await? {
            Vec::new()
        } else {
            vec![FormError::Field {
                field: field::HUMAN_CHECK,
                message: Message::HumanCheckFailed,
            }]
        })
    }

    async fn success(&self, _: &StepContext<'_>, _: &Form) -> AuthResult<Option<User>> {
        Ok(None)
    }
}
