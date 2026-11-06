//! The vocabulary of Cloud KMS, Google's OAuth 2.0 token endpoint and the metadata server.

pub(super) const DEFAULT_ENDPOINT: &str = "https://cloudkms.googleapis.com/";
pub(super) const API_VERSION: &str = "v1";
pub(super) const PATH_SEPARATOR: &str = "/";
/// Between a key's name and the method on it.
pub(super) const METHOD_SEPARATOR: &str = ":";
pub(super) const ENCRYPT: &str = "encrypt";
pub(super) const DECRYPT: &str = "decrypt";
pub(super) const AUTHORIZATION: &str = "authorization";
pub(super) const BEARER: &str = "Bearer";

/// The scope of the access tokens the server asks for.
pub(super) const SCOPE: &str = "https://www.googleapis.com/auth/cloudkms";
pub(super) const JWT_TYPE: &str = "JWT";
pub(super) const GRANT_TYPE: &str = "grant_type";
pub(super) const JWT_BEARER: &str = "urn:ietf:params:oauth:grant-type:jwt-bearer";
pub(super) const ASSERTION: &str = "assertion";
/// Seconds an assertion is valid.
pub(super) const ASSERTION_SECS: i64 = 3600;
/// The `type` of a service account's key file.
pub(super) const SERVICE_ACCOUNT: &str = "service_account";

pub(super) const DEFAULT_METADATA: &str = "http://metadata.google.internal/";
pub(super) const METADATA_TOKEN: &str =
    "computeMetadata/v1/instance/service-accounts/default/token";
pub(super) const METADATA_FLAVOR: &str = "metadata-flavor";
pub(super) const GOOGLE: &str = "Google";

/// Statuses of Google APIs that may pass on a later call.
pub(super) const PASSING_STATUSES: [&str; 4] = [
    "UNAVAILABLE",
    "RESOURCE_EXHAUSTED",
    "DEADLINE_EXCEEDED",
    "INTERNAL",
];
/// Access tokens are renewed once this share of their life passed: two thirds.
pub(super) const RENEWED_AFTER: (u32, u32) = (2, 3);
