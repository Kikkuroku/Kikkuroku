//! JOSE, PHC and `otpauth` names used by this crate.

/// JWK members and values (RFC 7517, RFC 7518, RFC 8037).
pub(crate) mod jwk {
    pub(crate) const KEY_TYPE: &str = "kty";
    pub(crate) const CURVE: &str = "crv";
    pub(crate) const MODULUS: &str = "n";
    pub(crate) const EXPONENT: &str = "e";
    pub(crate) const X: &str = "x";
    pub(crate) const Y: &str = "y";

    pub(crate) const RSA: &str = "RSA";
    pub(crate) const EC: &str = "EC";
    pub(crate) const OKP: &str = "OKP";

    pub(crate) const P256: &str = "P-256";
    pub(crate) const P384: &str = "P-384";
    pub(crate) const P521: &str = "P-521";
    pub(crate) const ED25519: &str = "Ed25519";

    /// `use` of signing keys.
    pub(crate) const SIGNATURE_USE: &str = "sig";

    /// Leading byte of an uncompressed elliptic curve point (SEC 1).
    pub(crate) const UNCOMPRESSED_POINT: u8 = 0x04;
}

/// JWS header parameters and serialization (RFC 7515).
pub(crate) mod jws {
    pub(crate) const CRITICAL: &str = "crit";
    /// Between the parts of the compact serialization.
    pub(crate) const SEPARATOR: &str = ".";
}

/// PHC string algorithm identifiers.
pub(crate) mod phc {
    pub(crate) const SHA256: &str = "sha256";
}

/// Key URI format of authenticator apps.
pub(crate) mod otpauth {
    pub(crate) const URI_PREFIX: &str = "otpauth://";
    pub(crate) const PATH_SEPARATOR: &str = "/";
    /// Between issuer and account in the label.
    pub(crate) const LABEL_SEPARATOR: &str = ":";

    pub(crate) const TOTP: &str = "totp";
    pub(crate) const HOTP: &str = "hotp";

    pub(crate) const SECRET: &str = "secret";
    pub(crate) const ISSUER: &str = "issuer";
    pub(crate) const ALGORITHM: &str = "algorithm";
    pub(crate) const DIGITS: &str = "digits";
    pub(crate) const PERIOD: &str = "period";
    pub(crate) const COUNTER: &str = "counter";

    pub(crate) const SHA1: &str = "SHA1";
    pub(crate) const SHA256: &str = "SHA256";
    pub(crate) const SHA512: &str = "SHA512";
}

/// Base32 and form encoding details.
pub(crate) mod encoding {
    pub(crate) const BASE32_PADDING: char = '=';
    /// How form encoding writes a space ...
    pub(crate) const FORM_SPACE: char = '+';
    /// ... and how a URI path needs it.
    pub(crate) const PERCENT_ENCODED_SPACE: &str = "%20";
}
