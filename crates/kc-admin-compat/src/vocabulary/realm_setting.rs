//! Keycloak's realm settings: the members refusals name, the rules of its password policy, its
//! values, and the defaults it falls back to.

pub(crate) const PASSWORD_POLICY: &str = "passwordPolicy";
pub(crate) const DEFAULT_SIGNATURE_ALGORITHM: &str = "defaultSignatureAlgorithm";
pub(crate) const BRUTE_FORCE_STRATEGY: &str = "bruteForceStrategy";
pub(crate) const OTP_POLICY_TYPE: &str = "otpPolicyType";
pub(crate) const OTP_POLICY_ALGORITHM: &str = "otpPolicyAlgorithm";
pub(crate) const OTP_POLICY_DIGITS: &str = "otpPolicyDigits";
pub(crate) const SECONDS_PER_DAY: u64 = 86_400;

/// `passwordPolicy`: rules such as `length(12) and notUsername`.
pub(crate) mod policy {
    pub(crate) const AND: &str = " and ";
    pub(crate) const OPEN: char = '(';
    pub(crate) const CLOSE: char = ')';
    pub(crate) const LENGTH: &str = "length";
    pub(crate) const MAX_LENGTH: &str = "maxLength";
    pub(crate) const DIGITS: &str = "digits";
    pub(crate) const LOWER_CASE: &str = "lowerCase";
    pub(crate) const UPPER_CASE: &str = "upperCase";
    pub(crate) const SPECIAL_CHARS: &str = "specialChars";
    pub(crate) const NOT_USERNAME: &str = "notUsername";
    pub(crate) const NOT_CONTAINS_USERNAME: &str = "notContainsUsername";
    pub(crate) const NOT_EMAIL: &str = "notEmail";
    pub(crate) const REGEX_PATTERN: &str = "regexPattern";
    pub(crate) const PASSWORD_HISTORY: &str = "passwordHistory";
    /// Days.
    pub(crate) const FORCE_EXPIRED_PASSWORD_CHANGE: &str = "forceExpiredPasswordChange";
    /// Seconds.
    pub(crate) const MAX_AUTH_AGE: &str = "maxAuthAge";
    pub(crate) const HASH_ALGORITHM: &str = "hashAlgorithm";
    pub(crate) const HASH_ITERATIONS: &str = "hashIterations";
    pub(crate) const RECOVERY_CODES_WARNING_THRESHOLD: &str = "recoveryCodesWarningThreshold";
    pub(crate) const DEFAULT_LENGTH: u64 = 8;
    pub(crate) const DEFAULT_MAX_LENGTH: u64 = 64;
    pub(crate) const DEFAULT_CHARACTERS: u64 = 1;
    pub(crate) const DEFAULT_HISTORY: u64 = 3;
    pub(crate) const DEFAULT_EXPIRY_DAYS: u64 = 365;
    pub(crate) const DEFAULT_MAX_AUTH_AGE: u64 = 300;
}

/// Session timeouts Keycloak uses for zero or less.
pub(crate) mod session {
    pub(crate) const DEFAULT_IDLE: u64 = 1800;
    pub(crate) const DEFAULT_MAX_LIFESPAN: u64 = 36_000;
    pub(crate) const DEFAULT_OFFLINE_IDLE: u64 = 2_592_000;
    pub(crate) const DEFAULT_OFFLINE_MAX_LIFESPAN: u64 = 5_184_000;
}

/// `bruteForceStrategy`.
pub(crate) mod brute_force {
    pub(crate) const MULTIPLE: &str = "MULTIPLE";
    pub(crate) const LINEAR: &str = "LINEAR";
}

/// `otpPolicyType` and `otpPolicyAlgorithm`.
pub(crate) mod otp {
    pub(crate) const TOTP: &str = "totp";
    pub(crate) const HOTP: &str = "hotp";
    pub(crate) const HMAC_SHA1: &str = "HmacSHA1";
    pub(crate) const HMAC_SHA256: &str = "HmacSHA256";
    pub(crate) const HMAC_SHA512: &str = "HmacSHA512";
    pub(crate) const DEFAULT_PERIOD: u64 = 30;
}
