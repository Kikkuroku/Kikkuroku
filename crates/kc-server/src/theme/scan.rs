use std::io;
use std::path::Path;

use kc_theme::{Ignored, ThemeFiles};

use super::directory::entries;

/// What a theme directory held when it was read: the files replacing built-in ones, and the
/// others.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Scan {
    pub(crate) files: ThemeFiles,
    pub(crate) ignored: Vec<Ignored>,
}

impl Scan {
    pub(crate) async fn of(directory: &Path) -> io::Result<Self> {
        let (files, ignored) = ThemeFiles::from_entries(entries(directory).await?);
        Ok(Self { files, ignored })
    }

    /// Logs the files that replace nothing.
    pub(crate) fn report(&self) {
        for file in &self.ignored {
            match file {
                Ignored::Unknown(path) => {
                    tracing::warn!(%path, "no built-in theme file has this path");
                }
                Ignored::NotText(path) => tracing::warn!(%path, "a template has to be UTF-8"),
            }
        }
    }
}
