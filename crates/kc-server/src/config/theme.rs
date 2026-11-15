use std::num::NonZeroU64;
use std::path::PathBuf;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::defaults;

/// The login pages' theme.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct ThemeConfig {
    /// The operator's theme directory: `templates/` and `static/` files replacing the built-in
    /// ones of the same name (`kc-server theme list`). Unset: the built-in theme alone.
    pub directory: Option<PathBuf>,
    /// How often the directory is read again; changed files take effect without a restart.
    pub reload_interval_secs: NonZeroU64,
}

impl Default for ThemeConfig {
    fn default() -> Self {
        Self {
            directory: None,
            reload_interval_secs: defaults::THEME_RELOAD_INTERVAL_SECS,
        }
    }
}
