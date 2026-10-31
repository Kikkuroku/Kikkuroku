//! JSON Schemas of the types that are serialized through another type.

use crate::realm::FiniteF64;
use crate::secret::MIN_PROVIDED_SECRET_CHARS;
use crate::{
    ClaimPath, LdapAttribute, LdapBindName, LdapDn, LdapUrl, NamePattern, ProvidedSecret,
    SecretHash, UsernameTemplate, WebOrigin,
};

macro_rules! schema_as {
    ($($name:ty => $schema:tt;)*) => {$(
        impl schemars::JsonSchema for $name {
            fn schema_name() -> std::borrow::Cow<'static, str> {
                stringify!($name).into()
            }

            fn inline_schema() -> bool {
                true
            }

            fn json_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
                schemars::json_schema!($schema)
            }
        }
    )*};
}

schema_as! {
    SecretHash => { "type": "string", "description": "a hash in PHC string format" };
    ProvidedSecret => { "type": "string", "minLength": MIN_PROVIDED_SECRET_CHARS, "writeOnly": true };
    ClaimPath => {
        "type": "string",
        "description": "claim names separated by dots; a backslash makes the next character literal"
    };
    FiniteF64 => { "type": "number" };
    UsernameTemplate => {
        "type": "string",
        "description": "text with `${ALIAS}` and `${CLAIM.path}`, each optionally followed by `| lowercase`, `| uppercase` or `| localpart`"
    };
    WebOrigin => { "type": "string", "format": "uri" };
    LdapUrl => { "type": "string", "description": "ldap://host[:port] or ldaps://host[:port]" };
    LdapDn => { "type": "string", "description": "a distinguished name (RFC 4514)" };
    LdapBindName => {
        "type": "string",
        "description": "a distinguished name, or an Active Directory account as DOMAIN\\user or user@domain"
    };
    LdapAttribute => { "type": "string", "description": "an attribute descriptor or numeric OID" };
    NamePattern => {
        "type": "string",
        "description": "a regular expression (the regex crate's syntax) matched against whole values"
    };
}
