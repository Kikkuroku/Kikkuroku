//! The theme of the login pages: the built-in one, or the operator's directory over it,
//! reloaded while the server runs.

mod cell;
mod directory;
mod error;
mod scan;

use std::path::Path;
use std::sync::Arc;

use kc_theme::{PageRenderer, Theme, ThemeError, ThemeFiles, UnavailableTheme};

use self::cell::Loaded;
pub use self::cell::ThemeCell;
pub use self::error::ThemeLoadError;
use self::scan::Scan;
use crate::config::ThemeConfig;

/// The built-in theme, or a stand-in failing every page when it could not be built.
pub(crate) fn built_in() -> Arc<dyn PageRenderer> {
    match Theme::built_in() {
        Ok(theme) => Arc::new(theme),
        Err(err) => {
            tracing::error!(error = %err, "the built-in theme could not be built");
            Arc::new(UnavailableTheme::new(&err))
        }
    }
}

/// The theme `config` names, read once: the built-in one without a directory. A directory that
/// cannot be read, or files that do not make a theme, are an error.
pub async fn initial(config: &ThemeConfig) -> Result<ThemeCell, ThemeLoadError> {
    let Some(directory) = &config.directory else {
        return Ok(ThemeCell::default());
    };
    let scan = Scan::of(directory)
        .await
        .map_err(ThemeLoadError::Unreadable)?;
    scan.report();
    let theme = build(scan.files.clone())
        .await
        .map_err(ThemeLoadError::Invalid)?;
    Ok(ThemeCell::new(Arc::new(theme), scan))
}

/// Reads `directory` again and, when it changed since `cell` last saw it, swaps in the theme
/// its files make; files that make none leave the current theme and are not built again.
pub(crate) async fn reload(cell: &ThemeCell, directory: &Path) {
    let scan = match Scan::of(directory).await {
        Ok(scan) => scan,
        Err(err) => {
            tracing::warn!(error = %err, "the theme directory could not be read");
            return;
        }
    };
    let current = cell.loaded();
    if scan == current.seen {
        return;
    }
    scan.report();
    let renderer = if scan.files == current.seen.files {
        current.renderer.clone()
    } else {
        rebuilt(&scan.files, &current.renderer).await
    };
    cell.store(Loaded {
        seen: scan,
        renderer,
    });
}

/// The theme `files` make, else `current`.
async fn rebuilt(files: &ThemeFiles, current: &Arc<dyn PageRenderer>) -> Arc<dyn PageRenderer> {
    match build(files.clone()).await {
        Ok(theme) => {
            tracing::info!("the theme was reloaded");
            Arc::new(theme)
        }
        Err(err) => {
            tracing::error!(error = %err, "the theme directory makes no theme; kept the current one");
            current.clone()
        }
    }
}

/// Builds the theme off the runtime's threads.
async fn build(files: ThemeFiles) -> Result<Theme, ThemeError> {
    tokio::task::spawn_blocking(move || Theme::with_files(&files))
        .await
        .map_err(ThemeError::new)?
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use kc_model::{Locale, Realm, RealmId, StringMap, TenantContext, TenantId};
    use kc_theme::{Audience, View};
    use uuid::Uuid;

    use super::*;

    const LOGGED_OUT: &str = "templates/logged-out.html";
    const BUILT_IN_TEXT: &str = "You have been signed out.";
    const FIRST: &str = "{% extends \"base.html\" %}{% block content %}<p>first</p>{% endblock %}";
    const SECOND: &str =
        "{% extends \"base.html\" %}{% block content %}<p>second</p>{% endblock %}";
    const BROKEN: &str = "{% block content %}";

    async fn directory_with(source: &str) -> PathBuf {
        let directory = std::env::temp_dir().join(Uuid::now_v7().to_string());
        write(&directory, source).await;
        directory
    }

    async fn write(directory: &Path, source: &str) {
        let path = directory.join(LOGGED_OUT);
        tokio::fs::create_dir_all(path.parent().unwrap())
            .await
            .unwrap();
        tokio::fs::write(path, source).await.unwrap();
    }

    fn page(cell: &ThemeCell) -> String {
        let realm = Realm::new(
            RealmId::generate(),
            TenantContext::new(TenantId::generate()),
            "main".parse().unwrap(),
        );
        let locale = Locale::parse("en").unwrap();
        cell.current()
            .render(
                View::LoggedOut,
                Audience {
                    realm: &realm,
                    locale: &locale,
                    texts: &StringMap::new(),
                    resources: "/resources",
                },
                "n0nce",
            )
            .unwrap()
    }

    fn configured(directory: &Path) -> ThemeConfig {
        ThemeConfig {
            directory: Some(directory.to_owned()),
            ..ThemeConfig::default()
        }
    }

    #[tokio::test]
    async fn without_a_directory_the_built_in_theme_shows() {
        let cell = initial(&ThemeConfig::default()).await.unwrap();
        assert!(page(&cell).contains(BUILT_IN_TEXT));
    }

    #[tokio::test]
    async fn changed_files_take_effect_and_broken_ones_keep_the_last_good_theme() {
        let directory = directory_with(FIRST).await;
        let cell = initial(&configured(&directory)).await.unwrap();
        assert!(page(&cell).contains("<p>first</p>"));

        write(&directory, SECOND).await;
        reload(&cell, &directory).await;
        assert!(page(&cell).contains("<p>second</p>"));

        write(&directory, BROKEN).await;
        reload(&cell, &directory).await;
        assert!(
            page(&cell).contains("<p>second</p>"),
            "the last good theme stays"
        );

        tokio::fs::remove_file(directory.join(LOGGED_OUT))
            .await
            .unwrap();
        reload(&cell, &directory).await;
        assert!(
            page(&cell).contains(BUILT_IN_TEXT),
            "a removed file is built in again"
        );
        tokio::fs::remove_dir_all(directory).await.unwrap();
    }

    #[tokio::test]
    async fn a_directory_that_makes_no_theme_stops_the_start() {
        let broken = directory_with(BROKEN).await;
        assert!(matches!(
            initial(&configured(&broken)).await,
            Err(ThemeLoadError::Invalid(_))
        ));
        let file = broken.join(LOGGED_OUT);
        assert!(matches!(
            initial(&configured(&file)).await,
            Err(ThemeLoadError::Unreadable(_))
        ));
        tokio::fs::remove_dir_all(broken).await.unwrap();
    }
}
