//! The theme pages render with, replaced while the server runs.

use std::fmt;
use std::sync::Arc;

use arc_swap::ArcSwap;
use kc_theme::PageRenderer;

use super::scan::Scan;

/// A renderer and the directory it was last offered; a failed reload keeps the renderer and
/// remembers the directory, so the same broken files are not built again.
pub(crate) struct Loaded {
    pub(crate) seen: Scan,
    pub(crate) renderer: Arc<dyn PageRenderer>,
}

/// The current theme, read once per page.
pub struct ThemeCell(ArcSwap<Loaded>);

impl fmt::Debug for ThemeCell {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ThemeCell").finish_non_exhaustive()
    }
}

impl ThemeCell {
    /// A cell holding `renderer`, built from `seen`.
    pub(crate) fn new(renderer: Arc<dyn PageRenderer>, seen: Scan) -> Self {
        Self(ArcSwap::from_pointee(Loaded { seen, renderer }))
    }

    pub fn current(&self) -> Arc<dyn PageRenderer> {
        self.0.load().renderer.clone()
    }

    pub(crate) fn loaded(&self) -> Arc<Loaded> {
        self.0.load_full()
    }

    pub(crate) fn store(&self, loaded: Loaded) {
        self.0.store(Arc::new(loaded));
    }
}

/// The built-in theme.
impl Default for ThemeCell {
    fn default() -> Self {
        Self::new(super::built_in(), Scan::default())
    }
}
