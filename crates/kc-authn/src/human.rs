//! Telling people from bots: a port vendors of challenges (CAPTCHAs) implement, run by the
//! `human-check` and `registration-human-check` steps.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::IpAddr;
use std::sync::Arc;

use async_trait::async_trait;
use kc_model::vocabulary::authenticator::config;
use kc_model::{ProviderId, StringMap};
use url::Url;

use crate::config::{ConfigEntries, ConfigError};
use crate::error::AuthResult;

/// A challenge only people pass, configured per realm on the step that runs it: `config` is
/// that step's configuration, e.g. the realm's site key and secret at the vendor.
#[async_trait]
pub trait HumanCheck: Send + Sync {
    /// Whether the step can run with `config`.
    fn check_config(&self, config: &StringMap) -> Result<(), ConfigError>;

    /// What the page shows so that a person can answer.
    fn widget(&self, config: &StringMap) -> Widget;

    /// Whether `answer`, what the widget put in the form, comes from a person at `ip`.
    async fn verify(
        &self,
        config: &StringMap,
        answer: &str,
        ip: Option<IpAddr>,
    ) -> AuthResult<bool>;
}

/// What a page needs to show a human check: the vendor's `script` turns the element of
/// `class` with the `data-*` attributes `data` into the challenge and puts the answer into the
/// form field `field`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Widget {
    pub script: Url,
    pub class: String,
    /// By name without the `data-` prefix.
    pub data: BTreeMap<String, String>,
    pub field: String,
    /// Origins of the challenge's frames, which the page's policy allows.
    pub frames: BTreeSet<String>,
}

/// The human checks steps may run, by id.
#[derive(Clone, Default)]
pub struct HumanChecks {
    checks: BTreeMap<ProviderId, Arc<dyn HumanCheck>>,
}

/// A human check with the step configuration it runs with.
#[derive(Clone, Copy)]
pub(crate) struct Configured<'a> {
    check: &'a dyn HumanCheck,
    config: &'a StringMap,
}

impl HumanChecks {
    #[must_use]
    pub fn with(self, id: ProviderId, check: Arc<dyn HumanCheck>) -> Self {
        Self {
            checks: self.checks.into_iter().chain([(id, check)]).collect(),
        }
    }

    /// The check `config` names, with `config`.
    pub(crate) fn configured<'a>(
        &'a self,
        config: Option<&'a StringMap>,
    ) -> Result<Configured<'a>, ConfigError> {
        let entries = ConfigEntries::of(config);
        let id = entries.required_parsed(config::HUMAN_CHECK, ProviderId::parse)?;
        let check = self
            .checks
            .get(&id)
            .ok_or(ConfigError::invalid(config::HUMAN_CHECK))?;
        let config = config.ok_or(ConfigError::missing(config::HUMAN_CHECK))?;
        check.check_config(config)?;
        Ok(Configured {
            check: check.as_ref(),
            config,
        })
    }
}

impl Configured<'_> {
    pub(crate) fn widget(self) -> Widget {
        self.check.widget(self.config)
    }

    /// Whether the answer the form carries in the widget's field comes from a person.
    pub(crate) async fn passes(self, answer: Option<&str>, ip: Option<IpAddr>) -> AuthResult<bool> {
        match answer.map(str::trim).filter(|answer| !answer.is_empty()) {
            Some(answer) => self.check.verify(self.config, answer, ip).await,
            None => Ok(false),
        }
    }
}

impl fmt::Debug for HumanChecks {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HumanChecks")
            .field("checks", &self.checks.keys().collect::<Vec<_>>())
            .finish()
    }
}
