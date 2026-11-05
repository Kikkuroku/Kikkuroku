//! The OCI distribution protocol's paths, media types and authorization.

pub(super) const HTTPS: &str = "https";
pub(super) const HTTP: &str = "http";
pub(super) const SCHEME_SEPARATOR: &str = "://";
pub(super) const PATH_SEPARATOR: &str = "/";
/// The distribution API's root below a registry's host.
pub(super) const API_VERSION: &str = "v2";
pub(super) const MANIFESTS: &str = "manifests";
pub(super) const BLOBS: &str = "blobs";

pub(super) const MANIFEST_TYPES: &str = "application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json";
pub(super) const INDEX_TYPES: [&str; 2] = [
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
];
pub(super) const WASM_LAYER: &str = "application/wasm";

pub(super) const BEARER: &str = "Bearer ";
pub(super) const BASIC: &str = "Basic ";
pub(super) const CREDENTIALS_SEPARATOR: &str = ":";
/// Query parameters of a token request.
pub(super) const SERVICE: &str = "service";
pub(super) const SCOPE: &str = "scope";
/// `repository:{name}:pull`, the scope of pulling `name`.
pub(super) const PULL_SCOPE: (&str, &str) = ("repository:", ":pull");
