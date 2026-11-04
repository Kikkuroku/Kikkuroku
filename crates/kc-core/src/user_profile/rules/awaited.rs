use std::collections::BTreeMap;
use std::sync::Arc;

use async_trait::async_trait;
use kc_model::{ProviderId, RealmContext, Rule, StringMap};
use kc_storage::TenantTransaction;

use crate::user_profile::error::{CustomViolation, FieldErrorKind};

/// A validator for `Validation::Custom` that is awaited, e.g. a WebAssembly component. The
/// profile's rules are synchronous: they read its verdicts, which
/// [`UserProfile::checked`](crate::user_profile::UserProfile::checked) fetches first.
#[async_trait]
pub trait AsyncValidator: Send + Sync {
    /// Checks one non-blank value of a profile of `realm` against the validator configuration
    /// of the attribute; a validator that cannot decide refuses the value.
    async fn check(
        &self,
        realm: RealmContext,
        config: &StringMap,
        value: &str,
    ) -> Result<(), CustomViolation>;
}

/// The awaited validators realms install themselves, found by name with the request's
/// transaction.
#[async_trait]
pub trait RealmValidators: Send + Sync {
    /// The validator `realm` runs as `name`; `None` when it installed none of that name, or one
    /// that validates no values, so the values are refused. A disabled one accepts every value.
    /// An error refuses every value it would have checked.
    async fn validator(
        &self,
        tx: &dyn TenantTransaction,
        realm: RealmContext,
        name: &ProviderId,
    ) -> Result<Option<Arc<dyn AsyncValidator>>, CustomViolation>;
}

/// One value an awaited validator checks with one configuration.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Check {
    pub(crate) provider: ProviderId,
    pub(crate) config: StringMap,
    pub(crate) value: String,
}

pub(crate) type Verdicts = BTreeMap<Check, Result<(), CustomViolation>>;

/// The verdict fetched for a value; a value without one is refused, so a path that did not
/// fetch verdicts never lets a value through unchecked.
pub(super) struct VerdictRule<'a> {
    verdicts: &'a Verdicts,
    provider: &'a ProviderId,
    config: &'a StringMap,
}

impl<'a> VerdictRule<'a> {
    pub(super) const fn new(
        verdicts: &'a Verdicts,
        provider: &'a ProviderId,
        config: &'a StringMap,
    ) -> Self {
        Self {
            verdicts,
            provider,
            config,
        }
    }
}

impl Rule<str> for VerdictRule<'_> {
    type Broken = FieldErrorKind;

    fn check(&self, value: &str) -> Result<(), FieldErrorKind> {
        let check = Check {
            provider: self.provider.clone(),
            config: self.config.clone(),
            value: value.to_owned(),
        };
        match self.verdicts.get(&check) {
            Some(verdict) => verdict.clone().map_err(FieldErrorKind::Custom),
            None => Err(FieldErrorKind::UnknownValidator(self.provider.clone())),
        }
    }
}
