use std::num::{NonZeroU64, NonZeroUsize};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use url::Url;

use super::defaults;

/// Password hashing (Argon2) in this process.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct PasswordHashingConfig {
    /// How many passwords are hashed or verified at once, each holding about 19 MiB while it
    /// runs; further logins wait for their turn. Unset: as many as the process may use CPUs.
    pub concurrency: Option<NonZeroUsize>,
}

/// Asking a Pwned Passwords range API whether new passwords appeared in breaches, for realms
/// whose policy refuses them. Only the first five hexadecimal digits of a password's SHA-1
/// leave the server (k-anonymity).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct BreachedPasswordsConfig {
    /// The range endpoint the prefix is appended to, e.g. a mirror's. Unset: the public API,
    /// `https://api.pwnedpasswords.com/range/`.
    pub range_url: Option<Url>,
    /// Per request; a password is accepted when no answer comes in time.
    pub timeout_secs: NonZeroU64,
    /// Largest answer read.
    pub max_bytes: usize,
}

impl Default for BreachedPasswordsConfig {
    fn default() -> Self {
        Self {
            range_url: None,
            timeout_secs: defaults::BREACHED_PASSWORDS_TIMEOUT_SECS,
            max_bytes: defaults::BREACHED_PASSWORDS_MAX_BYTES,
        }
    }
}
