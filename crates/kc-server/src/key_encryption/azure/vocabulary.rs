//! The vocabulary of Azure Key Vault, Microsoft Entra ID and the instance metadata service.

pub(super) const API_VERSION_PARAMETER: &str = "api-version";
pub(super) const API_VERSION: &str = "7.4";
pub(super) const KEYS: &str = "keys";
pub(super) const WRAP: &str = "wrapkey";
pub(super) const UNWRAP: &str = "unwrapkey";
/// RSA-OAEP with SHA-256.
pub(super) const ALGORITHM: &str = "RSA-OAEP-256";
pub(super) const AUTHORIZATION: &str = "authorization";

/// Between the version of the key that wrapped a data key and the wrapped key, in what is
/// stored.
pub(super) const VERSION_SEPARATOR: char = ':';

pub(super) const DEFAULT_AUTHORITY: &str = "https://login.microsoftonline.com/";
pub(super) const TOKEN_PATH: &str = "oauth2/v2.0/token";
pub(super) const CLIENT_ID: &str = "client_id";
pub(super) const SCOPE: &str = "scope";
pub(super) const GRANT_TYPE: &str = "grant_type";
pub(super) const CLIENT_CREDENTIALS: &str = "client_credentials";
pub(super) const CLIENT_SECRET: &str = "client_secret";
pub(super) const CLIENT_ASSERTION_TYPE: &str = "client_assertion_type";
pub(super) const JWT_BEARER: &str = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
pub(super) const CLIENT_ASSERTION: &str = "client_assertion";
/// After a vault's resource: the scope of its tokens.
pub(super) const DEFAULT_SCOPE: &str = "/.default";
pub(super) const RESOURCE_SCHEME: &str = "https://";

pub(super) const DEFAULT_IMDS: &str = "http://169.254.169.254/";
pub(super) const IMDS_TOKEN: &str = "metadata/identity/oauth2/token";
pub(super) const IMDS_API_VERSION: &str = "2018-02-01";
pub(super) const RESOURCE: &str = "resource";
pub(super) const METADATA_HEADER: &str = "metadata";
pub(super) const METADATA_VALUE: &str = "true";
