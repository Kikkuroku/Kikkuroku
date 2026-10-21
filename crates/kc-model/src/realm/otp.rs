use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::duration::seconds;
use crate::serde_util;

const DEFAULT_LOOK_AHEAD_WINDOW: u32 = 1;
const DEFAULT_TOTP_PERIOD: Duration = seconds(30);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OtpPolicy {
    pub algorithm: OtpAlgorithm,
    pub digits: OtpDigits,
    /// Codes accepted before/after the expected one (clock drift / counter skew).
    pub look_ahead_window: u32,
    pub kind: OtpKind,
}

impl Default for OtpPolicy {
    fn default() -> Self {
        Self {
            algorithm: OtpAlgorithm::default(),
            digits: OtpDigits::default(),
            look_ahead_window: DEFAULT_LOOK_AHEAD_WINDOW,
            kind: OtpKind::default(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OtpKind {
    Totp {
        #[serde(with = "serde_util::secs")]
        period: Duration,
        code_reusable: bool,
    },
    Hotp {
        initial_counter: u64,
    },
}

impl Default for OtpKind {
    fn default() -> Self {
        Self::Totp {
            period: DEFAULT_TOTP_PERIOD,
            code_reusable: false,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OtpAlgorithm {
    #[default]
    Sha1,
    Sha256,
    Sha512,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OtpDigits {
    #[default]
    Six,
    Eight,
}

impl OtpDigits {
    pub const fn count(self) -> u32 {
        match self {
            Self::Six => 6,
            Self::Eight => 8,
        }
    }
}
