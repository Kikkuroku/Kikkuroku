use std::collections::BTreeSet;
use std::num::NonZeroU32;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::serde_util;

/// `None`: no rule.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "each switch is a rule of its own, turned on or off independently"
)]
pub struct PasswordPolicy {
    pub min_length: Option<NonZeroU32>,
    pub max_length: Option<NonZeroU32>,
    pub min_digits: Option<NonZeroU32>,
    pub min_lowercase: Option<NonZeroU32>,
    pub min_uppercase: Option<NonZeroU32>,
    pub min_special: Option<NonZeroU32>,
    pub not_username: bool,
    pub not_email: bool,
    /// Not one of the most common passwords, whatever the case.
    #[serde(default)]
    pub not_common: bool,
    /// Words of the organization (its names, products, places) no password may contain,
    /// whatever the case.
    #[serde(default)]
    pub context_words: BTreeSet<String>,
    /// Not a password that appeared in known breaches, as the server's source tells.
    #[serde(default)]
    pub not_breached: bool,
    /// Regular expression the password must match.
    pub pattern: Option<String>,
    /// Number of previous passwords that may not be reused.
    pub history: Option<NonZeroU32>,
    /// Passwords older than this must be changed at next login.
    #[serde(with = "serde_util::option_secs")]
    pub expire_after: Option<Duration>,
}
