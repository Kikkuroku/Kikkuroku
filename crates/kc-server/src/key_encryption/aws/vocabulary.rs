//! The vocabulary of AWS's signatures, KMS and STS.

pub(super) const ALGORITHM: &str = "AWS4-HMAC-SHA256";
pub(super) const KEY_PREFIX: &str = "AWS4";
pub(super) const SCOPE_END: &str = "aws4_request";
pub(super) const STAMP_FORMAT: &str = "%Y%m%dT%H%M%SZ";
pub(super) const DATE_FORMAT: &str = "%Y%m%d";
pub(super) const AUTHORIZATION: &str = "authorization";
pub(super) const HOST: &str = "host";
pub(super) const DATE_HEADER: &str = "x-amz-date";
pub(super) const TOKEN_HEADER: &str = "x-amz-security-token";
pub(super) const TARGET_HEADER: &str = "x-amz-target";
pub(super) const CONTENT_TYPE_HEADER: &str = "content-type";
pub(super) const POST: &str = "POST";

/// KMS.
pub(super) const KMS: &str = "kms";
pub(super) const KMS_CONTENT_TYPE: &str = "application/x-amz-json-1.1";
pub(super) const ENCRYPT: &str = "TrentService.Encrypt";
pub(super) const DECRYPT: &str = "TrentService.Decrypt";
/// The entry of a data key's encryption context holding its context, as base64url.
pub(super) const CONTEXT_ENTRY: &str = "kikkuroku";
/// KMS's errors that may pass on a later call.
pub(super) const PASSING_ERRORS: [&str; 4] = [
    "ThrottlingException",
    "KMSInternalException",
    "DependencyTimeoutException",
    "KeyUnavailableException",
];
/// KMS's errors about the caller's keys, which new temporary keys may get past.
pub(super) const KEY_ERRORS: [&str; 3] = [
    "ExpiredTokenException",
    "UnrecognizedClientException",
    "InvalidSignatureException",
];
/// Between the namespace and the name of an error's `__type`.
pub(super) const TYPE_SEPARATOR: char = '#';

/// STS.
pub(super) const STS: &str = "sts";
pub(super) const STS_CONTENT_TYPE: &str = "application/x-www-form-urlencoded";
pub(super) const ACTION: &str = "Action";
pub(super) const ASSUME_ROLE: &str = "AssumeRoleWithWebIdentity";
pub(super) const VERSION: &str = "Version";
pub(super) const STS_VERSION: &str = "2011-06-15";
pub(super) const ROLE_ARN: &str = "RoleArn";
pub(super) const SESSION_NAME: &str = "RoleSessionName";
pub(super) const WEB_IDENTITY_TOKEN: &str = "WebIdentityToken";
pub(super) const ACCESS_KEY_ID: &str = "AccessKeyId";
pub(super) const SECRET_ACCESS_KEY: &str = "SecretAccessKey";
pub(super) const SESSION_TOKEN: &str = "SessionToken";
pub(super) const EXPIRATION: &str = "Expiration";
pub(super) const ERROR_CODE: &str = "Code";
pub(super) const ERROR_MESSAGE: &str = "Message";

/// The endpoints of a region, unless configured.
pub(super) const ENDPOINT_SCHEME: &str = "https://";
pub(super) const ENDPOINT_DOMAIN: &str = "amazonaws.com";
/// The most bytes of an answer read.
pub(super) const MAX_ANSWER_BYTES: usize = 64 * 1024;
/// Temporary keys are renewed once this share of their life passed: two thirds.
pub(super) const RENEWED_AFTER: (u32, u32) = (2, 3);
