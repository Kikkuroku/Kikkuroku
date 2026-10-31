//! LDAP protocol values (RFC 4511) and search filter syntax (RFC 4515).

/// How error messages list the failures behind them.
pub(crate) mod report {
    /// Between what failed and why.
    pub(crate) const CAUSE: &str = ": ";
    /// Between failures.
    pub(crate) const SEPARATOR: &str = "; ";
}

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
    /// After an attribute: the presence filter.
    pub(crate) const PRESENT: &str = "=*";
    /// Characters of assertion values written as `\` and two hex digits (RFC 4515 section 3).
    pub(crate) const ESCAPED: [(char, &str); 5] = [
        ('\\', "\\5c"),
        ('*', "\\2a"),
        ('(', "\\28"),
        (')', "\\29"),
        ('\0', "\\00"),
    ];
}
