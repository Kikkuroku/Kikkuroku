//! Components pulled from OCI registries at startup (`[components.install]`), as Grafana
//! installs plugins: each reference pinned by the digest of its manifest, so every instance
//! runs the same bytes.

mod challenge;
mod reference;
mod registry;

use std::fmt;
use std::time::Duration;

use futures::{StreamExt, TryStreamExt, stream};

use self::reference::ComponentReference;
use self::registry::{Credentials, PullError, Registry};
use crate::config::{ComponentsConfig, RegistryConfig};
use crate::extension::ExtensionError;

/// Attempts at pulling a component; the first retry waits `FIRST_RETRY`, each later one twice as
/// long as the one before.
const ATTEMPTS: u32 = 4;
const FIRST_RETRY: Duration = Duration::from_secs(1);
/// The largest component pulled.
const COMPONENT_BYTES: usize = 64 << 20;
const UNDERSCORE: char = '_';
const HYPHEN: &str = "-";

/// The components `config` installs by reference, pulled: the extension each is, `_` in its
/// name standing for `-`, and its bytes.
pub(super) async fn pulled(
    config: &ComponentsConfig,
) -> Result<Vec<(String, Vec<u8>)>, ExtensionError> {
    stream::iter(&config.install)
        .then(|(name, reference)| async move {
            let failed = |error: &dyn fmt::Display| {
                ExtensionError::new(format!("component {name}: {error}"))
            };
            let reference: ComponentReference =
                reference.parse().map_err(|error: String| failed(&error))?;
            let registry = config
                .registries
                .values()
                .find(|registry| registry.host == reference.registry());
            let bytes = attempted(registry, &reference)
                .await
                .map_err(|error| failed(&error))?;
            tracing::info!(
                component = %name,
                reference = %reference,
                bytes = bytes.len(),
                "pulled a component"
            );
            Ok((name.to_lowercase().replace(UNDERSCORE, HYPHEN), bytes))
        })
        .try_collect()
        .await
}

/// `reference` pulled, transient failures retried with growing pauses.
async fn attempted(
    config: Option<&RegistryConfig>,
    reference: &ComponentReference,
) -> Result<Vec<u8>, PullError> {
    let credentials = config.and_then(|config| {
        config
            .username
            .as_deref()
            .zip(config.password.as_ref())
            .map(|(username, password)| Credentials {
                username,
                password: password.expose(),
            })
    });
    let registry = Registry::new(config.is_some_and(|config| config.insecure), credentials)?;
    let mut attempt = 1;
    let mut pause = FIRST_RETRY;
    loop {
        match registry.pull(reference, COMPONENT_BYTES).await {
            Err(error) if error.is_transient() && attempt < ATTEMPTS => {
                tracing::warn!(%reference, attempt, %error, "pulling a component failed; trying again");
                tokio::time::sleep(pause).await;
                attempt = attempt.saturating_add(1);
                pause = pause.saturating_mul(2);
            }
            pulled => return pulled,
        }
    }
}
