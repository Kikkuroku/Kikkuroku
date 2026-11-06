use std::error::Error;
use std::fmt;

use crate::{Asset, Audience, View};

/// Turns views into HTML.
pub trait PageRenderer: Send + Sync {
    /// `view` as a page whose inline scripts and styles carry `nonce`, the response's CSP
    /// nonce; no other inline script or style may run.
    fn render(
        &self,
        view: View<'_>,
        audience: Audience<'_>,
        nonce: &str,
    ) -> Result<String, ThemeError>;

    /// Locales the renderer has texts for.
    fn locales(&self) -> Vec<&str>;

    /// The asset `name` its pages load.
    fn asset(&self, name: &str) -> Option<&Asset>;
}

#[derive(Debug)]
pub struct ThemeError(Box<dyn Error + Send + Sync>);

impl fmt::Display for ThemeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl Error for ThemeError {}

impl ThemeError {
    /// Building a theme failed for `reason`, e.g. a task building it stopped.
    pub fn new(reason: impl Error + Send + Sync + 'static) -> Self {
        Self(Box::new(reason))
    }
}

/// Stands in for a theme that could not be built: every page fails with why.
#[derive(Debug)]
pub struct UnavailableTheme(String);

impl UnavailableTheme {
    #[must_use]
    pub fn new(reason: &ThemeError) -> Self {
        Self(reason.to_string())
    }
}

impl PageRenderer for UnavailableTheme {
    fn render(&self, _: View<'_>, _: Audience<'_>, _: &str) -> Result<String, ThemeError> {
        Err(ThemeError(self.0.clone().into()))
    }

    fn locales(&self) -> Vec<&str> {
        Vec::new()
    }

    fn asset(&self, _: &str) -> Option<&Asset> {
        None
    }
}
