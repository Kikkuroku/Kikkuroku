//! SAML 2.0 names this crate writes.

/// The namespace of SAML metadata (SAML Metadata 2.0).
pub const METADATA_NAMESPACE: &str = "urn:oasis:names:tc:SAML:2.0:metadata";
/// The namespace of SAML 2.0 protocol messages; `protocolSupportEnumeration` names it.
pub const PROTOCOL_NAMESPACE: &str = "urn:oasis:names:tc:SAML:2.0:protocol";
/// The namespace of SAML 2.0 assertions.
pub const ASSERTION_NAMESPACE: &str = "urn:oasis:names:tc:SAML:2.0:assertion";
/// The only SAML version messages may have.
pub const VERSION: &str = "2.0";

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
    pub(crate) const INDEX: &str = "index";
    pub(crate) const ALGORITHM: &str = "Algorithm";
    /// `use` of keys that sign.
    pub(crate) const SIGNING: &str = "signing";
    /// `use` of keys that encryption is for.
    pub(crate) const ENCRYPTION: &str = "encryption";
}

/// `xs:boolean` true as this crate writes it.
pub(crate) const WRITTEN_TRUE: &str = "true";
/// `xs:boolean` false as this crate writes it.
pub(crate) const WRITTEN_FALSE: &str = "false";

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

/// Prefixes of the namespaces in messages this crate writes.
pub(crate) mod prefix {
    pub(crate) const SAMLP: &str = "samlp";
    pub(crate) const SAML: &str = "saml";
}

/// Elements and attributes of protocol messages (SAML Core 3).
pub(crate) mod samlp {
    pub(crate) const AUTHN_REQUEST: &str = "AuthnRequest";
    pub(crate) const RESPONSE: &str = "Response";
    pub(crate) const LOGOUT_REQUEST: &str = "LogoutRequest";
    pub(crate) const LOGOUT_RESPONSE: &str = "LogoutResponse";
    pub(crate) const SESSION_INDEX: &str = "SessionIndex";
    pub(crate) const NOT_ON_OR_AFTER: &str = "NotOnOrAfter";
    pub(crate) const REASON: &str = "Reason";
    pub(crate) const STATUS: &str = "Status";
    pub(crate) const STATUS_CODE: &str = "StatusCode";
    pub(crate) const STATUS_MESSAGE: &str = "StatusMessage";
    pub(crate) const IN_RESPONSE_TO: &str = "InResponseTo";
    pub(crate) const VALUE: &str = "Value";
    pub(crate) const NAME_ID_POLICY: &str = "NameIDPolicy";
    pub(crate) const REQUESTED_AUTHN_CONTEXT: &str = "RequestedAuthnContext";
    pub(crate) const ID: &str = "ID";
    pub(crate) const VERSION: &str = "Version";
    pub(crate) const ISSUE_INSTANT: &str = "IssueInstant";
    pub(crate) const DESTINATION: &str = "Destination";
    pub(crate) const ASSERTION_CONSUMER_SERVICE_URL: &str = "AssertionConsumerServiceURL";
    pub(crate) const PROTOCOL_BINDING: &str = "ProtocolBinding";
    pub(crate) const FORCE_AUTHN: &str = "ForceAuthn";
    pub(crate) const IS_PASSIVE: &str = "IsPassive";
    pub(crate) const FORMAT: &str = "Format";
    pub(crate) const COMPARISON: &str = "Comparison";
    pub(crate) const ALLOW_CREATE: &str = "AllowCreate";
}

/// Elements and attributes of assertions (SAML Core 2).
pub(crate) mod saml {
    pub(crate) const ASSERTION: &str = "Assertion";
    pub(crate) const ENCRYPTED_ASSERTION: &str = "EncryptedAssertion";
    pub(crate) const ISSUER: &str = "Issuer";
    pub(crate) const SUBJECT: &str = "Subject";
    pub(crate) const NAME_ID: &str = "NameID";
    pub(crate) const SUBJECT_CONFIRMATION: &str = "SubjectConfirmation";
    pub(crate) const SUBJECT_CONFIRMATION_DATA: &str = "SubjectConfirmationData";
    pub(crate) const CONDITIONS: &str = "Conditions";
    pub(crate) const AUDIENCE_RESTRICTION: &str = "AudienceRestriction";
    pub(crate) const AUDIENCE: &str = "Audience";
    pub(crate) const ONE_TIME_USE: &str = "OneTimeUse";
    pub(crate) const AUTHN_STATEMENT: &str = "AuthnStatement";
    pub(crate) const AUTHN_CONTEXT: &str = "AuthnContext";
    pub(crate) const AUTHN_CONTEXT_CLASS_REF: &str = "AuthnContextClassRef";
    pub(crate) const ATTRIBUTE_STATEMENT: &str = "AttributeStatement";
    pub(crate) const ATTRIBUTE: &str = "Attribute";
    pub(crate) const ATTRIBUTE_VALUE: &str = "AttributeValue";
    pub(crate) const ID: &str = "ID";
    pub(crate) const VERSION: &str = "Version";
    pub(crate) const ISSUE_INSTANT: &str = "IssueInstant";
    pub(crate) const FORMAT: &str = "Format";
    pub(crate) const NAME_QUALIFIER: &str = "NameQualifier";
    pub(crate) const SP_NAME_QUALIFIER: &str = "SPNameQualifier";
    pub(crate) const METHOD: &str = "Method";
    pub(crate) const NOT_BEFORE: &str = "NotBefore";
    pub(crate) const NOT_ON_OR_AFTER: &str = "NotOnOrAfter";
    pub(crate) const RECIPIENT: &str = "Recipient";
    pub(crate) const IN_RESPONSE_TO: &str = "InResponseTo";
    pub(crate) const AUTHN_INSTANT: &str = "AuthnInstant";
    pub(crate) const SESSION_INDEX: &str = "SessionIndex";
    pub(crate) const SESSION_NOT_ON_OR_AFTER: &str = "SessionNotOnOrAfter";
    pub(crate) const NAME: &str = "Name";
    pub(crate) const NAME_FORMAT: &str = "NameFormat";
    pub(crate) const FRIENDLY_NAME: &str = "FriendlyName";
    /// The subject confirmation of bearer assertions (SAML Profiles 3.3).
    pub(crate) const BEARER: &str = "urn:oasis:names:tc:SAML:2.0:cm:bearer";
}

/// Notes of a provider's client session.
pub mod note {
    /// The name the provider knows the user by.
    pub const NAME_ID: &str = "saml_name_id";
    /// The format of that name, by its URI.
    pub const NAME_ID_FORMAT: &str = "saml_name_id_format";
}

/// Notes of a user session that came from a SAML identity provider: the `NameID` it gave the
/// user, which its logout requests carry.
pub mod broker_note {
    pub const NAME_ID: &str = "saml_broker_name_id";
    pub const NAME_ID_FORMAT: &str = "saml_broker_name_id_format";
    pub const NAME_QUALIFIER: &str = "saml_broker_name_qualifier";
    pub const SP_NAME_QUALIFIER: &str = "saml_broker_sp_name_qualifier";
}

/// Starts the IDs of messages and assertions, which are `xs:ID`s.
pub const ID_PREFIX: &str = "ID_";

/// Why a logout request is sent (SAML Core 3.7.3): the user logged out.
pub(crate) const USER_LOGOUT: &str = "urn:oasis:names:tc:SAML:2.0:logout:user";

/// How long after its `IssueInstant` a logout request of an identity provider is taken.
pub const LOGOUT_REQUEST_MAX_AGE_SECS: i64 = 300;

/// The authentication context class of a login that reached no requested one.
pub const UNSPECIFIED_CONTEXT: &str = "urn:oasis:names:tc:SAML:2.0:ac:classes:unspecified";

/// Status codes of responses (SAML Core 3.2.2.2).
pub(crate) mod status {
    pub(crate) const SUCCESS: &str = "urn:oasis:names:tc:SAML:2.0:status:Success";
    pub(crate) const REQUESTER: &str = "urn:oasis:names:tc:SAML:2.0:status:Requester";
    pub(crate) const RESPONDER: &str = "urn:oasis:names:tc:SAML:2.0:status:Responder";
    pub(crate) const VERSION_MISMATCH: &str = "urn:oasis:names:tc:SAML:2.0:status:VersionMismatch";
    pub(crate) const AUTHN_FAILED: &str = "urn:oasis:names:tc:SAML:2.0:status:AuthnFailed";
    pub(crate) const INVALID_NAME_ID_POLICY: &str =
        "urn:oasis:names:tc:SAML:2.0:status:InvalidNameIDPolicy";
    pub(crate) const NO_AUTHN_CONTEXT: &str = "urn:oasis:names:tc:SAML:2.0:status:NoAuthnContext";
    pub(crate) const NO_PASSIVE: &str = "urn:oasis:names:tc:SAML:2.0:status:NoPassive";
    pub(crate) const REQUEST_DENIED: &str = "urn:oasis:names:tc:SAML:2.0:status:RequestDenied";
    pub(crate) const REQUEST_UNSUPPORTED: &str =
        "urn:oasis:names:tc:SAML:2.0:status:RequestUnsupported";
    pub(crate) const UNSUPPORTED_BINDING: &str =
        "urn:oasis:names:tc:SAML:2.0:status:UnsupportedBinding";
}

/// `Comparison` values of `RequestedAuthnContext` (SAML Core 3.3.2.2.1).
pub(crate) mod comparison {
    pub(crate) const EXACT: &str = "exact";
    pub(crate) const MINIMUM: &str = "minimum";
    pub(crate) const MAXIMUM: &str = "maximum";
    pub(crate) const BETTER: &str = "better";
}
