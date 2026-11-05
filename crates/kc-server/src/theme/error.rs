use std::error::Error;
use std::fmt;
use std::io;

use kc_theme::ThemeError;

/// Why the theme directory gives no theme at startup.
#[derive(Debug)]
pub enum ThemeLoadError {
    Unreadable(io::Error),
    Invalid(ThemeError),
}

impl fmt::Display for ThemeLoadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unreadable(err) => write!(f, "the theme directory could not be read: {err}"),
            Self::Invalid(err) => write!(f, "the theme directory makes no theme: {err}"),
        }
    }
}

impl Error for ThemeLoadError {}
