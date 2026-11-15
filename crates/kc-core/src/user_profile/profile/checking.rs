use std::collections::BTreeSet;

use kc_model::realm::Validation;
use kc_storage::TenantTransaction;

use super::super::access::Situation;
use super::super::changes::AttributeChanges;
use super::super::context::ProfileTarget;
use super::super::error::FieldError;
use super::super::resolve::Run;
use super::super::rules::{Check, ValidatorRegistry};
use super::super::values::{current_values, normalize};

use super::{ProfileUpdate, UserProfile};

/// Validates `changes` to the profile of `target`; see [`UserProfile::validate`].
pub fn validate_profile(
    profile: &UserProfile<'_>,
    target: ProfileTarget<'_>,
    changes: &AttributeChanges,
) -> Result<ProfileUpdate, Vec<FieldError>> {
    profile.validate(target, changes)
}

impl UserProfile<'_> {
    /// Validates `changes` and applies them to `target`. Every attribute the context may edit
    /// is checked, changed or not: required attributes need a value, single-valued ones at most
    /// one, and every value has to pass the attribute's validations (and a length limit when
    /// it has none). Attributes the context may not edit must be left out or submitted
    /// unchanged. Uniqueness of usernames and e-mail addresses is left to the caller.
    pub fn validate(
        &self,
        target: ProfileTarget<'_>,
        changes: &AttributeChanges,
    ) -> Result<ProfileUpdate, Vec<FieldError>> {
        let attributes = self.attributes(target);
        Run {
            config: self.config,
            validators: self.validators,
            situation: self.situation(target),
            changes,
            attributes: &attributes,
        }
        .outcome()
        .map(|(user, changed)| ProfileUpdate { user, changed })
    }

    /// This profile's validators with the verdicts of the awaited ones on every value the rules
    /// could check when validating `changes` to `target`: the submitted, current and default
    /// values of each attribute one of them validates. The realm's own validators are found
    /// with `tx`.
    pub async fn checked(
        &self,
        tx: &dyn TenantTransaction,
        target: ProfileTarget<'_>,
        changes: &AttributeChanges,
    ) -> ValidatorRegistry {
        let Some(realm) = self.realm.filter(|_| self.validators.awaits_any()) else {
            return self.validators.clone();
        };
        let checks: BTreeSet<Check> = self
            .definitions()
            .flat_map(|definition| {
                let name = definition.name.as_str();
                let values: BTreeSet<String> = changes
                    .get(name)
                    .map(|submitted| normalize(name, submitted))
                    .unwrap_or_default()
                    .into_iter()
                    .chain(
                        target
                            .existing()
                            .map(|user| current_values(user, name))
                            .unwrap_or_default(),
                    )
                    .chain(definition.default_value.iter().cloned())
                    .collect();
                definition
                    .validations
                    .iter()
                    .filter_map(|validation| match validation {
                        Validation::Custom { validator, config }
                            if self.validators.awaits(validator) =>
                        {
                            Some((validator, config))
                        }
                        _ => None,
                    })
                    .flat_map(|(provider, config)| {
                        values.iter().map(|value| Check {
                            provider: provider.clone(),
                            config: config.clone(),
                            value: value.clone(),
                        })
                    })
                    .collect::<Vec<_>>()
            })
            .collect();
        Box::pin(self.validators.with_verdicts(tx, realm, checks)).await
    }

    /// [`Self::validate`] with the verdicts of the awaited validators fetched first
    /// ([`Self::checked`]).
    pub async fn validate_checked(
        &self,
        tx: &dyn TenantTransaction,
        target: ProfileTarget<'_>,
        changes: &AttributeChanges,
    ) -> Result<ProfileUpdate, Vec<FieldError>> {
        let validators = Box::pin(self.checked(tx, target, changes)).await;
        let profile: UserProfile<'_> = *self;
        profile
            .with_validators(&validators)
            .validate(target, changes)
    }

    pub(super) fn situation<'s>(&'s self, target: ProfileTarget<'s>) -> Situation<'s> {
        Situation {
            context: self.context,
            login: self.login,
            scopes: self.scopes,
            target,
            locked: self.locked,
        }
    }
}
