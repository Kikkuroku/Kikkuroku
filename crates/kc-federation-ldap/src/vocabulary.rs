//! LDAP protocol values (RFC 4511) and search filter syntax (RFC 4515).

/// Digits of lowercase hexadecimal.
pub(crate) const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";
pub(crate) const HEX_RADIX: u32 = 16;
/// Hex digits a byte is written with.
pub(crate) const BYTE_DIGITS: usize = 2;

/// The string form of distinguished names (RFC 4514).
pub(crate) mod dn {
    pub(crate) const ESCAPE: char = '\\';
    pub(crate) const RDN_SEPARATOR: char = ',';
    /// Joins the values of a multi-valued relative name.
    pub(crate) const VALUE_SEPARATOR: char = '+';
    pub(crate) const TYPE_VALUE_SEPARATOR: char = '=';
    /// Characters escaped wherever they are in an attribute value (RFC 4514 section 2.4).
    pub(crate) const RESERVED: [char; 8] = [',', '+', '"', '\\', '<', '>', ';', '='];
    /// Escaped at the start of a value.
    pub(crate) const LEADING_HASH: char = '#';
    /// Escaped at the start and the end of a value.
    pub(crate) const SPACE: char = ' ';
}

/// Active Directory's matching rule for transitive group memberships
/// (`LDAP_MATCHING_RULE_IN_CHAIN`).
pub(crate) const IN_CHAIN: &str = "1.2.840.113556.1.4.1941";

/// Attribute descriptions with options (RFC 4512 section 2.5): Active Directory sends large
/// multi-valued attributes in ranges, as `member;range=0-1499`.
pub(crate) const RANGE_OPTION: &str = ";range=";

/// How error messages list the failures behind them.
pub(crate) mod report {
    /// Between what failed and why.
    pub(crate) const CAUSE: &str = ": ";
    /// Between failures.
    pub(crate) const SEPARATOR: &str = "; ";
}

/// What Active Directory tells in the diagnostic message of a refused bind, as
/// `…AcceptSecurityContext error, data 532, v…`: the reason as hex digits after the marker.
pub(crate) mod bind_refusal {
    pub(crate) const MARKER: &str = "AcceptSecurityContext error, data ";
    pub(crate) const PASSWORD_EXPIRED: &str = "532";
    pub(crate) const ACCOUNT_DISABLED: &str = "533";
    pub(crate) const PASSWORD_RESET: &str = "773";
    pub(crate) const ACCOUNT_LOCKED: &str = "775";
}

/// The attribute list asking a search for no attributes (RFC 4511 section 4.5.1.8).
pub(crate) const NO_ATTRIBUTES: &str = "1.1";

/// Result codes (RFC 4511 section 4.1.9).
pub(crate) mod result {
    pub(crate) const SUCCESS: u32 = 0;
    pub(crate) const INVALID_CREDENTIALS: u32 = 49;
}

/// The string form of search filters.
pub(crate) mod filter {
    pub(crate) const OPEN: char = '(';
    pub(crate) const CLOSE: char = ')';
    pub(crate) const AND: char = '&';
    pub(crate) const OR: char = '|';
    pub(crate) const NOT: char = '!';
    pub(crate) const EQUALS: char = '=';
    pub(crate) const AT_LEAST: &str = ">=";
    /// Separates an attribute and a matching rule in an extensible match.
    pub(crate) const RULE_SEPARATOR: char = ':';
    /// Closes the rule of an extensible match before the value.
    pub(crate) const EXTENSIBLE: &str = ":=";
    /// After an attribute: the presence filter.
    pub(crate) const PRESENT: &str = "=*";
    /// Starts a byte written as two hex digits.
    pub(crate) const BYTE_ESCAPE: char = '\\';
    /// Characters of assertion values written as `\` and two hex digits (RFC 4515 section 3).
    pub(crate) const ESCAPED: [(char, &str); 5] = [
        ('\\', "\\5c"),
        ('*', "\\2a"),
        ('(', "\\28"),
        (')', "\\29"),
        ('\0', "\\00"),
    ];
}

/// Attributes and values of user entries.
pub(crate) mod user {
    pub(crate) const OBJECT_CLASS: &str = "objectClass";
    /// Separates the first and the last name in a full name.
    pub(crate) const FULL_NAME_SEPARATOR: char = ' ';
    /// Active Directory's account flags, as a decimal integer.
    pub(crate) const ACCOUNT_CONTROL: &str = "userAccountControl";
    /// The account control flag of disabled accounts (`ACCOUNTDISABLE`).
    pub(crate) const ACCOUNT_DISABLED: i64 = 0x0002;
    /// The account control flag of accounts that may have no password (`PASSWD_NOTREQD`).
    pub(crate) const PASSWORD_NOT_REQUIRED: i64 = 0x0020;
    /// The account control flag of expired passwords (`PASSWORD_EXPIRED`).
    pub(crate) const PASSWORD_EXPIRED: i64 = 0x0080_0000;
    /// Active Directory's time of the last password change.
    pub(crate) const PASSWORD_LAST_SET: &str = "pwdLastSet";
    /// `pwdLastSet` of passwords to be changed at the next sign-in.
    pub(crate) const PASSWORD_CHANGE_REQUIRED: i64 = 0;
    /// `pwdLastSet` written to make it the current time.
    pub(crate) const PASSWORD_SET_NOW: i64 = -1;
    /// When an entry last changed (RFC 4512 section 3.3.14), and Active Directory's own.
    pub(crate) const MODIFY_TIMESTAMP: &str = "modifyTimestamp";
    pub(crate) const WHEN_CHANGED: &str = "whenChanged";
    /// Generalized time (RFC 4517 section 3.3.13) as directories compare it, and as Active
    /// Directory writes it.
    pub(crate) const GENERALIZED_TIME: &str = "%Y%m%d%H%M%SZ";
    pub(crate) const ACTIVE_DIRECTORY_TIME: &str = "%Y%m%d%H%M%S.0Z";
    /// Active Directory's write-only password attribute.
    pub(crate) const UNICODE_PASSWORD: &str = "unicodePwd";
    /// Surrounds a password written to `unicodePwd`.
    pub(crate) const PASSWORD_QUOTE: char = '"';
    /// Active Directory's binary id of an entry.
    pub(crate) const OBJECT_GUID: &str = "objectGUID";
    /// The byte length of a GUID.
    pub(crate) const GUID_BYTES: usize = 16;
    /// The order the bytes of an Active Directory GUID are written in, by group.
    pub(crate) const GUID_GROUPS: [&[usize]; 5] = [
        &[3, 2, 1, 0],
        &[5, 4],
        &[7, 6],
        &[8, 9],
        &[10, 11, 12, 13, 14, 15],
    ];
    pub(crate) const GUID_SEPARATOR: &str = "-";
}
