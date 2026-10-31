use std::num::NonZeroUsize;

use serde::{Deserialize, Serialize};

/// Password hashing (Argon2) in this process.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PasswordHashingConfig {
    /// How many passwords are hashed or verified at once, each holding about 19 MiB while it
    /// runs; further logins wait for their turn. Unset: as many as the process may use CPUs.
    pub concurrency: Option<NonZeroUsize>,
}
