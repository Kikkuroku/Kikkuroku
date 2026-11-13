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
    /// A file of forbidden passwords on the Keycloak server.
    pub(crate) const PASSWORD_BLACKLIST: &str = "passwordBlacklist";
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

pub(crate) const EVENTS_LISTENERS: &str = "eventsListeners";
pub(crate) const SUPPORTED_LOCALES: &str = "supportedLocales";
pub(crate) const DEFAULT_LOCALE: &str = "defaultLocale";
/// The language of realms without internationalization.
pub(crate) const ENGLISH: &str = "en";

/// Event listeners, and the realm attribute of the admin events' expiration (seconds).
pub(crate) mod event {
    /// Keycloak's default listener, logging successes at `DEBUG` and errors at `WARN`.
    pub(crate) const JBOSS_LOGGING: &str = "jboss-logging";
    pub(crate) const ADMIN_EVENTS_EXPIRATION: &str = "adminEventsExpiration";
}

/// Keys of `browserSecurityHeaders`; an empty value sends no header.
pub(crate) mod header {
    pub(crate) const CONTENT_SECURITY_POLICY: &str = "contentSecurityPolicy";
    pub(crate) const CONTENT_SECURITY_POLICY_REPORT_ONLY: &str = "contentSecurityPolicyReportOnly";
    pub(crate) const STRICT_TRANSPORT_SECURITY: &str = "strictTransportSecurity";
    pub(crate) const X_FRAME_OPTIONS: &str = "xFrameOptions";
    pub(crate) const X_CONTENT_TYPE_OPTIONS: &str = "xContentTypeOptions";
    pub(crate) const X_ROBOTS_TAG: &str = "xRobotsTag";
    pub(crate) const REFERRER_POLICY: &str = "referrerPolicy";
}

/// Realm attributes of CIBA and pushed authorization requests, in seconds.
pub(crate) mod oauth {
    pub(crate) const CIBA_DELIVERY_MODE: &str = "cibaBackchannelTokenDeliveryMode";
    pub(crate) const CIBA_EXPIRES_IN: &str = "cibaExpiresIn";
    pub(crate) const CIBA_INTERVAL: &str = "cibaInterval";
    pub(crate) const PAR_REQUEST_URI_LIFESPAN: &str = "parRequestUriLifespan";
    pub(crate) const POLL: &str = "poll";
    pub(crate) const PING: &str = "ping";
}

/// The realm attribute mapping `acr` values to levels, as JSON.
pub(crate) const ACR_LOA_MAP: &str = "acr.loa.map";

/// Values of the WebAuthn policies, and the members refusals name (without the policy's prefix,
/// `webAuthnPolicy` or `webAuthnPolicyPasswordless`).
pub(crate) mod webauthn {
    pub(crate) const NOT_SPECIFIED: &str = "not specified";
    /// `requireResidentKey`, which `residentKey` replaced.
    pub(crate) const YES: &str = "Yes";
    pub(crate) const NO: &str = "No";
    pub(crate) const RP_ID: &str = "RpId";
    pub(crate) const ATTESTATION: &str = "AttestationConveyancePreference";
    pub(crate) const AUTHENTICATOR_ATTACHMENT: &str = "AuthenticatorAttachment";
    pub(crate) const RESIDENT_KEY: &str = "ResidentKey";
    pub(crate) const REQUIRE_RESIDENT_KEY: &str = "RequireResidentKey";
    pub(crate) const USER_VERIFICATION: &str = "UserVerificationRequirement";
    pub(crate) const ACCEPTABLE_AAGUIDS: &str = "AcceptableAaguids";
    pub(crate) const EXTRA_ORIGINS: &str = "ExtraOrigins";
}

/// The user profile, kept as the configuration of Keycloak's user profile component.
pub(crate) mod profile {
    /// The component's type among the realm's `components`.
    pub(crate) const COMPONENT: &str = "org.keycloak.userprofile.UserProfileProvider";
    pub(crate) const CONFIG: &str = "config";
    /// The configuration entry holding the profile as JSON.
    pub(crate) const KEY: &str = "kc.user.profile.config";
}
