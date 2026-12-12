//! JOSE, PHC, X.509 and `otpauth` names used by this crate.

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
    /// `use` of keys content is encrypted for.
    pub(crate) const ENCRYPTION_USE: &str = "enc";

    /// Leading byte of an uncompressed elliptic curve point (SEC 1).
    pub(crate) const UNCOMPRESSED_POINT: u8 = 0x04;

    /// Members holding private or symmetric key material (RFC 7518 section 6).
    pub(crate) const PRIVATE_MEMBERS: [&str; 8] = ["d", "p", "q", "dp", "dq", "qi", "oth", "k"];
}

/// JWE header members and shape (RFC 7516).
pub(crate) mod jwe {
    /// The compression of the content, which is not supported.
    pub(crate) const COMPRESSION: &str = "zip";
    /// Parts of the compact serialization.
    pub(crate) const PARTS: usize = 5;
    /// The most keys tried for a JWE whose header names none.
    pub(crate) const MAX_UNNAMED_KEY_ATTEMPTS: usize = 2;
}

/// PEM encapsulation boundaries (RFC 7468).
pub(crate) mod pem {
    /// Starts every boundary line.
    pub(crate) const BOUNDARY: &str = "-----";
    pub(crate) const BEGIN: &str = "BEGIN ";
    pub(crate) const END: &str = "END ";
    /// The label of PKCS #8 private keys.
    pub(crate) const PRIVATE_KEY: &str = "PRIVATE KEY";
    /// The label of X.509 certificates.
    pub(crate) const CERTIFICATE: &str = "CERTIFICATE";
    /// Base64 characters per line when encoding.
    pub(crate) const LINE_LEN: usize = 64;
    pub(crate) const LINE_BREAK: &str = "\n";
}

/// Distinguished names (RFC 4514).
pub(crate) mod dn {
    pub(crate) const COMMON_NAME: &str = "2.5.4.3";
    pub(crate) const EMAIL_ADDRESS: &str = "1.2.840.113549.1.9.1";

    /// Attribute type keywords and their OIDs: RFC 4514 section 3, the attributes of EV
    /// certificates and PKCS #9 `emailAddress`. Other types are written as dotted OIDs.
    pub(crate) const KEYWORDS: [(&str, &str); 13] = [
        ("CN", COMMON_NAME),
        ("L", "2.5.4.7"),
        ("ST", "2.5.4.8"),
        ("O", "2.5.4.10"),
        ("OU", "2.5.4.11"),
        ("C", "2.5.4.6"),
        ("STREET", "2.5.4.9"),
        ("DC", "0.9.2342.19200300.100.1.25"),
        ("UID", "0.9.2342.19200300.100.1.1"),
        ("SERIALNUMBER", "2.5.4.5"),
        ("BUSINESSCATEGORY", "2.5.4.15"),
        ("JURISDICTIONCOUNTRYNAME", "1.3.6.1.4.1.311.60.2.1.3"),
        ("EMAILADDRESS", EMAIL_ADDRESS),
    ];
    /// Further keywords accepted when parsing.
    pub(crate) const ALIASES: [(&str, &str); 1] = [("E", EMAIL_ADDRESS)];

    /// Between relative distinguished names ...
    pub(crate) const RDN_SEPARATOR: char = ',';
    /// ... between the attributes of a multi-valued one ...
    pub(crate) const ATTRIBUTE_SEPARATOR: char = '+';
    /// ... and between an attribute's type and value.
    pub(crate) const TYPE_SEPARATOR: char = '=';
    /// Between the arcs of a dotted OID.
    pub(crate) const OID_SEPARATOR: char = '.';
    pub(crate) const ESCAPE: char = '\\';
    /// Starts a value given as the hex of its BER encoding.
    pub(crate) const ENCODED_VALUE: char = '#';
    /// Escaped wherever they occur in a value.
    pub(crate) const SPECIAL: [char; 7] = ['"', '+', ',', ';', '<', '>', '\\'];
    /// Escaped at the start and the end of a value, and allowed around separators.
    pub(crate) const SPACE: char = ' ';
    /// Escaped at the start of a value.
    pub(crate) const LEADING_SPECIAL: [char; 2] = [SPACE, ENCODED_VALUE];
    /// Escaped as hex anywhere.
    pub(crate) const NULL: char = '\0';
    pub(crate) const ESCAPED_NULL: &str = "\\00";
}

/// JWS header parameters and serialization (RFC 7515).
pub(crate) mod jws {
    pub(crate) const CRITICAL: &str = "crit";
    /// The public key a JWS was signed with (RFC 7515 section 4.1.3).
    pub(crate) const JWK: &str = "jwk";
    /// Between the parts of the compact serialization.
    pub(crate) const SEPARATOR: &str = ".";
}

/// PHC string algorithm identifiers.
pub(crate) mod phc {
    pub(crate) const SHA256: &str = "sha256";
    /// Prefix of every Argon2 algorithm id (`argon2id`, `argon2i`, `argon2d`).
    pub(crate) const ARGON2: &str = "argon2";
    pub(crate) const PBKDF2_SHA256: &str = "pbkdf2-sha256";
    pub(crate) const PBKDF2_SHA512: &str = "pbkdf2-sha512";
    /// The PBKDF2 iteration count parameter.
    pub(crate) const ITERATIONS: &str = "i";
    /// The Argon2 version, memory (KiB), time (iterations) and parallelism parameters.
    pub(crate) const VERSION: &str = "v";
    pub(crate) const MEMORY: &str = "m";
    pub(crate) const TIME: &str = "t";
    pub(crate) const PARALLELISM: &str = "p";
    pub(crate) const SEPARATOR: char = '$';
    pub(crate) const PARAMETER_SEPARATOR: char = ',';
    pub(crate) const PARAMETER_VALUE: char = '=';
}

/// Keycloak's password credential data.
pub(crate) mod keycloak {
    pub(crate) const ARGON2: &str = "argon2";
    /// Members of `additionalParameters` of Argon2 credentials.
    pub(crate) const TYPE: &str = "type";
    pub(crate) const VERSION: &str = "version";
    pub(crate) const MEMORY: &str = "memory";
    pub(crate) const PARALLELISM: &str = "parallelism";
    /// Argon2 variants, which complete the PHC algorithm id after `argon2`.
    pub(crate) const ARGON2_TYPES: [&str; 3] = ["id", "i", "d"];
    /// Keycloak's Argon2 versions and their PHC `v` values.
    pub(crate) const ARGON2_VERSIONS: [(&str, u32); 2] = [("1.3", 0x13), ("1.0", 0x10)];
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

/// Recovery codes.
pub(crate) mod recovery {
    /// 136 bits: 28 base32 characters in seven groups. From 112 bits on a plain hash stores
    /// them safely (OWASP ASVS 6.5.2), and unguessable values have at least 128 (11.5.1).
    pub(crate) const CODE_BYTES: usize = 17;
    pub(crate) const GROUP_LEN: usize = 4;
    pub(crate) const GROUP_SEPARATOR: char = '-';
}

/// CBOR encoding (RFC 8949).
pub(crate) mod cbor {
    /// The major type sits in the top three bits of the initial byte ...
    pub(crate) const MAJOR_TYPE_SHIFT: u8 = 5;
    /// ... the additional information in the low five.
    pub(crate) const ADDITIONAL_INFO_MASK: u8 = 0x1f;

    pub(crate) mod major {
        pub(crate) const UNSIGNED: u8 = 0;
        pub(crate) const NEGATIVE: u8 = 1;
        pub(crate) const BYTES: u8 = 2;
        pub(crate) const TEXT: u8 = 3;
        pub(crate) const ARRAY: u8 = 4;
        pub(crate) const MAP: u8 = 5;
        pub(crate) const SIMPLE: u8 = 7;
    }

    /// Additional information values below this are the argument itself.
    pub(crate) const ONE_BYTE_ARGUMENT: u8 = 24;
    pub(crate) const TWO_BYTE_ARGUMENT: u8 = 25;
    pub(crate) const FOUR_BYTE_ARGUMENT: u8 = 26;
    pub(crate) const EIGHT_BYTE_ARGUMENT: u8 = 27;

    pub(crate) mod simple {
        pub(crate) const FALSE: u8 = 20;
        pub(crate) const TRUE: u8 = 21;
        pub(crate) const NULL: u8 = 22;
    }

    /// Nesting deeper than this is rejected.
    pub(crate) const MAX_DEPTH: usize = 16;
    /// Arrays and maps with more entries than this are rejected.
    pub(crate) const MAX_ENTRIES: usize = 256;
}

/// COSE key parameters and algorithm identifiers (RFC 9052, RFC 9053, RFC 8230).
pub(crate) mod cose {
    pub(crate) mod label {
        pub(crate) const KEY_TYPE: i128 = 1;
        pub(crate) const ALGORITHM: i128 = 3;
        /// EC2 and OKP keys.
        pub(crate) const CURVE: i128 = -1;
        pub(crate) const X: i128 = -2;
        pub(crate) const Y: i128 = -3;
        /// RSA keys.
        pub(crate) const MODULUS: i128 = -1;
        pub(crate) const EXPONENT: i128 = -2;
    }

    pub(crate) mod key_type {
        pub(crate) const OKP: i128 = 1;
        pub(crate) const EC2: i128 = 2;
        pub(crate) const RSA: i128 = 3;
    }

    pub(crate) mod curve {
        pub(crate) const P256: i128 = 1;
        pub(crate) const P384: i128 = 2;
        pub(crate) const P521: i128 = 3;
        pub(crate) const ED25519: i128 = 6;
    }

    pub(crate) mod algorithm {
        pub(crate) const ES256: i64 = -7;
        pub(crate) const EDDSA: i64 = -8;
        pub(crate) const ES384: i64 = -35;
        pub(crate) const ES512: i64 = -36;
        pub(crate) const PS256: i64 = -37;
        pub(crate) const RS256: i64 = -257;
    }

    /// Length of an Ed25519 public key.
    pub(crate) const ED25519_KEY_LEN: usize = 32;
}

/// Web Authentication (W3C WebAuthn Level 3).
pub(crate) mod webauthn {
    /// `type` of collected client data.
    pub(crate) mod ceremony {
        pub(crate) const CREATE: &str = "webauthn.create";
        pub(crate) const GET: &str = "webauthn.get";
    }

    /// Members of an attestation object.
    pub(crate) mod attestation_object {
        pub(crate) const FORMAT: &str = "fmt";
        pub(crate) const STATEMENT: &str = "attStmt";
        pub(crate) const AUTHENTICATOR_DATA: &str = "authData";
    }

    /// Attestation statement format identifiers.
    pub(crate) mod format {
        pub(crate) const NONE: &str = "none";
        pub(crate) const PACKED: &str = "packed";
        pub(crate) const FIDO_U2F: &str = "fido-u2f";
    }

    /// Members of `packed` and `fido-u2f` attestation statements.
    pub(crate) mod statement {
        pub(crate) const ALGORITHM: &str = "alg";
        pub(crate) const SIGNATURE: &str = "sig";
        pub(crate) const CERTIFICATES: &str = "x5c";
    }

    /// Authenticator data flags.
    pub(crate) mod flag {
        pub(crate) const USER_PRESENT: u8 = 0x01;
        pub(crate) const USER_VERIFIED: u8 = 0x04;
        pub(crate) const BACKUP_ELIGIBLE: u8 = 0x08;
        pub(crate) const BACKED_UP: u8 = 0x10;
        pub(crate) const ATTESTED_CREDENTIAL: u8 = 0x40;
        pub(crate) const EXTENSIONS: u8 = 0x80;
    }

    pub(crate) const RP_ID_HASH_LEN: usize = 32;
    pub(crate) const SIGN_COUNT_LEN: usize = 4;
    pub(crate) const AAGUID_LEN: usize = 16;
    pub(crate) const CREDENTIAL_ID_LENGTH_LEN: usize = 2;
    pub(crate) const MAX_CREDENTIAL_ID_LEN: usize = 1023;

    /// Leads the data a `fido-u2f` attestation signs.
    pub(crate) const U2F_RESERVED_BYTE: u8 = 0x00;

    /// `id-fido-gen-ce-aaguid`: the extension of an attestation certificate naming the model.
    pub(crate) const AAGUID_EXTENSION: &str = "1.3.6.1.4.1.45724.1.1.4";
    /// The DER tag of an octet string.
    pub(crate) const DER_OCTET_STRING: u8 = 0x04;

    /// `type` of public key credentials.
    pub(crate) const PUBLIC_KEY: &str = "public-key";

    /// Random bytes in a challenge.
    pub(crate) const CHALLENGE_BYTES: usize = 32;
}
