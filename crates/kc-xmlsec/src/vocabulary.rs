//! XML names, namespaces and escapes used by this crate.

/// The namespace the `xml` prefix is bound to (Namespaces in XML 1.0 section 3).
pub const XML_NAMESPACE: &str = "http://www.w3.org/XML/1998/namespace";
/// The namespace of namespace declarations, which nothing may be bound to.
pub const XMLNS_NAMESPACE: &str = "http://www.w3.org/2000/xmlns/";

/// The namespace of XML signatures (XML Signature Syntax and Processing 1.1).
pub const DSIG_NAMESPACE: &str = "http://www.w3.org/2000/09/xmldsig#";
/// Exclusive canonicalization without comments, also the namespace of `InclusiveNamespaces`.
pub const EXC_C14N: &str = "http://www.w3.org/2001/10/xml-exc-c14n#";
/// The namespace of XML encryption (XML Encryption Syntax and Processing).
pub const XENC_NAMESPACE: &str = "http://www.w3.org/2001/04/xmlenc#";
/// The namespace of XML Encryption 1.1 additions (`MGF`).
pub const XENC11_NAMESPACE: &str = "http://www.w3.org/2009/xmlenc11#";
/// The ID attribute SAML elements are signed by (unqualified).
pub const SAML_ID: &str = "ID";

pub(crate) mod prefix {
    pub(crate) const XML: &str = "xml";
    pub(crate) const XMLNS: &str = "xmlns";
    /// The default namespace's key among the namespaces in scope.
    pub(crate) const DEFAULT: &str = "";
    /// Of the XML signature namespace in signatures this crate writes.
    pub(crate) const DSIG: &str = "ds";
    /// Stands for the default namespace in an `InclusiveNamespaces` `PrefixList`.
    pub(crate) const DEFAULT_TOKEN: &str = "#default";
}

/// Elements and attributes of XML encryption.
pub(crate) mod xenc {
    pub(crate) const ENCRYPTED_DATA: &str = "EncryptedData";
    pub(crate) const ENCRYPTED_KEY: &str = "EncryptedKey";
    pub(crate) const ENCRYPTION_METHOD: &str = "EncryptionMethod";
    pub(crate) const CIPHER_DATA: &str = "CipherData";
    pub(crate) const CIPHER_VALUE: &str = "CipherValue";
    pub(crate) const MGF: &str = "MGF";
    pub(crate) const TYPE: &str = "Type";
    /// `Type` of encrypted data that is an element.
    pub(crate) const ELEMENT_TYPE: &str = "http://www.w3.org/2001/04/xmlenc#Element";
    /// Prefixes of the elements this crate writes.
    pub(crate) const PREFIX: &str = "xenc";
    pub(crate) const PREFIX_11: &str = "xenc11";
}

/// Elements and attributes of XML signatures.
pub(crate) mod dsig {
    pub(crate) const SIGNATURE: &str = "Signature";
    pub(crate) const SIGNED_INFO: &str = "SignedInfo";
    pub(crate) const CANONICALIZATION_METHOD: &str = "CanonicalizationMethod";
    pub(crate) const SIGNATURE_METHOD: &str = "SignatureMethod";
    pub(crate) const REFERENCE: &str = "Reference";
    pub(crate) const TRANSFORMS: &str = "Transforms";
    pub(crate) const TRANSFORM: &str = "Transform";
    pub(crate) const DIGEST_METHOD: &str = "DigestMethod";
    pub(crate) const DIGEST_VALUE: &str = "DigestValue";
    pub(crate) const SIGNATURE_VALUE: &str = "SignatureValue";
    pub(crate) const KEY_INFO: &str = "KeyInfo";
    pub(crate) const KEY_NAME: &str = "KeyName";
    pub(crate) const X509_DATA: &str = "X509Data";
    pub(crate) const X509_CERTIFICATE: &str = "X509Certificate";
    pub(crate) const INCLUSIVE_NAMESPACES: &str = "InclusiveNamespaces";
    pub(crate) const ALGORITHM: &str = "Algorithm";
    pub(crate) const URI: &str = "URI";
    pub(crate) const PREFIX_LIST: &str = "PrefixList";
    /// Before the ID in a same-document reference.
    pub(crate) const FRAGMENT: &str = "#";
}

pub(crate) mod separator {
    /// Between a prefix and a local name.
    pub(crate) const QNAME: char = ':';
}

/// The only XML version and encoding documents may declare.
pub(crate) mod declaration {
    pub(crate) const VERSION: &str = "1.0";
    pub(crate) const ENCODING: &str = "utf-8";
}

/// What exclusive canonicalization writes.
pub(crate) mod canonical {
    pub(crate) const START_TAG_OPEN: &str = "<";
    pub(crate) const END_TAG_OPEN: &str = "</";
    pub(crate) const TAG_CLOSE: &str = ">";
    pub(crate) const SPACE: &str = " ";
    pub(crate) const ATTRIBUTE_OPEN: &str = "=\"";
    pub(crate) const ATTRIBUTE_CLOSE: &str = "\"";
    pub(crate) const XMLNS: &str = "xmlns";
    pub(crate) const AMP: &str = "&amp;";
    pub(crate) const LT: &str = "&lt;";
    pub(crate) const GT: &str = "&gt;";
    pub(crate) const QUOT: &str = "&quot;";
    pub(crate) const TAB: &str = "&#x9;";
    pub(crate) const LF: &str = "&#xA;";
    pub(crate) const CR: &str = "&#xD;";
}
