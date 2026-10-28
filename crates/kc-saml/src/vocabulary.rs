//! SAML 2.0 names this crate writes.

/// The namespace of SAML metadata (SAML Metadata 2.0).
pub const METADATA_NAMESPACE: &str = "urn:oasis:names:tc:SAML:2.0:metadata";
/// The namespace of SAML 2.0 protocol messages; `protocolSupportEnumeration` names it.
pub const PROTOCOL_NAMESPACE: &str = "urn:oasis:names:tc:SAML:2.0:protocol";
/// The media type of SAML metadata documents.
pub const METADATA_MEDIA_TYPE: &str = "application/samlmetadata+xml";

/// Elements and attributes of SAML metadata.
pub(crate) mod md {
    /// Of the metadata namespace in documents this crate writes.
    pub(crate) const PREFIX: &str = "md";
    pub(crate) const ENTITIES_DESCRIPTOR: &str = "EntitiesDescriptor";
    pub(crate) const ENTITY_DESCRIPTOR: &str = "EntityDescriptor";
    pub(crate) const IDP_SSO_DESCRIPTOR: &str = "IDPSSODescriptor";
    pub(crate) const SP_SSO_DESCRIPTOR: &str = "SPSSODescriptor";
    pub(crate) const KEY_DESCRIPTOR: &str = "KeyDescriptor";
    pub(crate) const ENCRYPTION_METHOD: &str = "EncryptionMethod";
    pub(crate) const SINGLE_LOGOUT_SERVICE: &str = "SingleLogoutService";
    pub(crate) const NAME_ID_FORMAT: &str = "NameIDFormat";
    pub(crate) const SINGLE_SIGN_ON_SERVICE: &str = "SingleSignOnService";
    pub(crate) const ASSERTION_CONSUMER_SERVICE: &str = "AssertionConsumerService";
    pub(crate) const ENTITY_ID: &str = "entityID";
    pub(crate) const PROTOCOL_SUPPORT: &str = "protocolSupportEnumeration";
    pub(crate) const AUTHN_REQUESTS_SIGNED: &str = "AuthnRequestsSigned";
    pub(crate) const WANT_ASSERTIONS_SIGNED: &str = "WantAssertionsSigned";
    pub(crate) const USE: &str = "use";
    pub(crate) const BINDING: &str = "Binding";
    pub(crate) const LOCATION: &str = "Location";
    pub(crate) const IS_DEFAULT: &str = "isDefault";
    pub(crate) const ALGORITHM: &str = "Algorithm";
    /// `use` of keys that sign.
    pub(crate) const SIGNING: &str = "signing";
    /// `use` of keys that encryption is for.
    pub(crate) const ENCRYPTION: &str = "encryption";
}

/// The lexical forms of `xs:boolean` true (XML Schema Part 2 section 3.2.2).
pub(crate) const TRUE: [&str; 2] = ["true", "1"];

/// Parameters of the HTTP-Redirect and HTTP-POST bindings (SAML Bindings 3.4.4, 3.5.4).
pub mod parameter {
    pub const SAML_REQUEST: &str = "SAMLRequest";
    pub const SAML_RESPONSE: &str = "SAMLResponse";
    pub const RELAY_STATE: &str = "RelayState";
    pub const SIG_ALG: &str = "SigAlg";
    pub const SIGNATURE: &str = "Signature";
}

/// Separators of URL query strings.
pub(crate) mod query {
    pub(crate) const PAIRS: &str = "&";
    pub(crate) const NAME_VALUE: &str = "=";
    /// A space in a form-encoded value.
    pub(crate) const SPACE: &str = "+";
}
