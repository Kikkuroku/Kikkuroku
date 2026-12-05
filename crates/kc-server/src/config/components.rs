use std::collections::BTreeMap;
use std::num::{NonZeroU32, NonZeroU64, NonZeroUsize};
use std::path::PathBuf;

use kc_model::Secret;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::{defaults, reference};

/// The operator's WebAssembly components (server feature `wasm`): `<name>.wasm` files, each an
/// extension named like its file, and components pulled by reference, each an extension named
/// like its entry; configured in `[extensions.<name>]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct ComponentsConfig {
    /// The directory holding the `<name>.wasm` files; unset, none are loaded.
    pub directory: Option<PathBuf>,
    /// Components pulled from OCI registries at startup, by the extension each is (`_` standing
    /// for `-`): references pinned by the digest of their manifest, e.g.
    /// `ghcr.io/acme/kafka-events:1.0.0@sha256:…`.
    pub install: BTreeMap<String, String>,
    /// How registries are reached, under names of the operator's choosing.
    pub registries: BTreeMap<String, RegistryConfig>,
    /// Time a call may run.
    pub cpu_millis: NonZeroU64,
    /// Time a call may take in all, waiting for a free slot included.
    pub wall_millis: NonZeroU64,
    /// Memory of each call: its linear memories and the garbage-collected heap of languages
    /// compiled to Wasm GC (Scala), where live objects get about half, together; `concurrency`
    /// times this is what calls may hold at once.
    pub memory_mib: NonZeroU32,
    /// Calls running at once on an instance; more wait.
    pub concurrency: NonZeroU32,
    /// HTTP requests one call of an event sink may send.
    pub http_requests: NonZeroU32,
    /// The largest answer to such a request read, in bytes.
    pub http_max_bytes: usize,
    /// The largest request body a component's route is given, in bytes; read only once the
    /// component is known.
    pub request_max_bytes: NonZeroUsize,
    /// How long such a request may take.
    pub http_timeout_secs: NonZeroU64,
    /// Allows `http` URLs besides `https`, for development.
    pub allow_http: bool,
    /// Allows requests to loopback, private, link-local and other addresses that are not
    /// public, e.g. services of the operator's own network.
    pub private_networks: bool,
    /// The components realms install through the admin API.
    pub realms: RealmComponentsConfig,
}

/// A registry components are pulled from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RegistryConfig {
    /// The host references name, with its port if it has one.
    pub host: String,
    /// Who the server signs in as; anonymous when unset.
    pub username: Option<String>,
    /// That user's password or token.
    #[serde(default, deserialize_with = "reference::optional_secret")]
    #[schemars(extend("x-secret" = true))]
    pub password: Option<Secret>,
    /// Reached over `http`, e.g. a registry for development.
    #[serde(default)]
    pub insecure: bool,
}

/// The components realms install: off unless enabled, run with tighter limits than the
/// operator's.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct RealmComponentsConfig {
    /// Lets realm administrators upload and install components through the admin API.
    pub enabled: bool,
    /// The largest module a realm may upload, in bytes.
    pub module_max_bytes: usize,
    /// Time a call may run.
    pub cpu_millis: NonZeroU64,
    /// Time a call may take in all.
    pub wall_millis: NonZeroU64,
    /// Time a call waits for a free slot at most, its tenant's and the instance's; after that
    /// it fails as unavailable. Logins and token requests wait with their database
    /// transaction open, so this stays short.
    pub queue_millis: NonZeroU64,
    /// Memory of each call: its linear memories and its garbage-collected heap together.
    pub memory_mib: NonZeroU32,
    /// Calls of realms' components, and compilations of their modules, running at once on an
    /// instance; more wait.
    pub concurrency: NonZeroU32,
    /// Compiled modules an instance keeps, the least recently used dropped first.
    pub compiled_modules: NonZeroU64,
}

impl Default for RealmComponentsConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            module_max_bytes: defaults::REALM_COMPONENT_MODULE_MAX_BYTES,
            cpu_millis: defaults::REALM_COMPONENT_CPU_MILLIS,
            wall_millis: defaults::REALM_COMPONENT_WALL_MILLIS,
            queue_millis: defaults::REALM_COMPONENT_QUEUE_MILLIS,
            memory_mib: defaults::REALM_COMPONENT_MEMORY_MIB,
            concurrency: defaults::REALM_COMPONENT_CONCURRENCY,
            compiled_modules: defaults::REALM_COMPONENT_COMPILED_MODULES,
        }
    }
}

impl Default for ComponentsConfig {
    fn default() -> Self {
        Self {
            directory: None,
            install: BTreeMap::new(),
            registries: BTreeMap::new(),
            cpu_millis: defaults::COMPONENT_CPU_MILLIS,
            wall_millis: defaults::COMPONENT_WALL_MILLIS,
            memory_mib: defaults::COMPONENT_MEMORY_MIB,
            concurrency: defaults::COMPONENT_CONCURRENCY,
            http_requests: defaults::COMPONENT_HTTP_REQUESTS,
            http_max_bytes: defaults::COMPONENT_HTTP_MAX_BYTES,
            request_max_bytes: defaults::COMPONENT_REQUEST_MAX_BYTES,
            http_timeout_secs: defaults::COMPONENT_HTTP_TIMEOUT_SECS,
            allow_http: false,
            private_networks: false,
            realms: RealmComponentsConfig::default(),
        }
    }
}
