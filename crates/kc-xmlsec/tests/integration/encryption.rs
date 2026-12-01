use std::collections::BTreeSet;

use kc_crypto::DecryptionKey;
use kc_crypto::x509::Certificate;
use kc_xmlsec::vocabulary::{DSIG_NAMESPACE, XENC_NAMESPACE};
use kc_xmlsec::{
    DataEncryption, Document, Element, Limits, MAX_ENCRYPTED_KEYS, XmlErrorKind, canonicalize,
    decrypt_element, encrypt_element, parse,
};
use rcgen::{CertificateParams, KeyPair};

const SAML: &str = "urn:oasis:names:tc:SAML:2.0:assertion";
const PROTOCOL: &str = "urn:oasis:names:tc:SAML:2.0:protocol";
const XS: &str = "http://www.w3.org/2001/XMLSchema";
const XSI: &str = "http://www.w3.org/2001/XMLSchema-instance";
/// An assertion Keycloak's tests encrypted with AES-128-CBC and RSA PKCS #1 v1.5.
const KEYCLOAK_CBC: &str = include_str!("fixtures/keycloak-cbc-encrypted-assertion.xml");

/// An RSA key and a certificate for it.
struct Recipient {
    key: DecryptionKey,
    certificate: Certificate,
}

fn new_recipient() -> Recipient {
    let pair = KeyPair::generate_for(&rcgen::PKCS_RSA_SHA256).unwrap();
    let issued = CertificateParams::new(vec!["sp.example".to_owned()])
        .unwrap()
        .self_signed(&pair)
        .unwrap();
    Recipient {
        key: DecryptionKey::from_pkcs8(&pair.serialize_der()).unwrap(),
        certificate: Certificate::from_der(issued.der()).unwrap(),
    }
}

fn parsed(xml: &str) -> Document {
    parse(xml.as_bytes(), &Limits::default()).unwrap()
}

/// A response whose assertion types an attribute value with a prefix declared on the
/// response alone.
fn response() -> String {
    format!(
        "<samlp:Response xmlns:samlp=\"{PROTOCOL}\" xmlns:saml=\"{SAML}\" xmlns:xs=\"{XS}\" \
         xmlns:xsi=\"{XSI}\" ID=\"_r\"><saml:Issuer>idp</saml:Issuer>\
         <saml:Assertion ID=\"_a\"><saml:Issuer>idp</saml:Issuer><saml:AttributeStatement>\
         <saml:Attribute Name=\"role\"><saml:AttributeValue xsi:type=\"xs:string\">manager\
         </saml:AttributeValue></saml:Attribute></saml:AttributeStatement></saml:Assertion>\
         </samlp:Response>"
    )
}

fn assertion(document: &Document) -> &Element {
    document
        .root()
        .child_elements()
        .find(|child| child.name().is(Some(SAML), "Assertion"))
        .unwrap()
}

/// The encrypted assertion as SAML wraps it.
fn wrapped(encrypted: &str) -> String {
    format!(
        "<saml:EncryptedAssertion xmlns:saml=\"{SAML}\" xmlns:xenc=\"{XENC_NAMESPACE}\" \
         xmlns:ds=\"{DSIG_NAMESPACE}\">{encrypted}</saml:EncryptedAssertion>"
    )
}

fn encrypted(recipient: &Recipient, method: DataEncryption) -> String {
    let document = parsed(&response());
    let encrypted = encrypt_element(assertion(&document), &recipient.certificate, method).unwrap();
    canonicalize(&encrypted, &BTreeSet::new())
}

fn decrypted(xml: &str, keys: &[DecryptionKey]) -> Result<Document, XmlErrorKind> {
    let container = parsed(xml);
    decrypt_element(container.root(), keys, &Limits::default()).map_err(|err| err.kind())
}

#[test]
fn encrypted_assertions_decrypt_to_themselves() {
    let recipient = new_recipient();
    let original = parsed(&response());
    let expected = canonicalize(assertion(&original), &BTreeSet::new());
    for method in DataEncryption::ALL {
        let decrypted = decrypted(
            &wrapped(&encrypted(&recipient, method)),
            std::slice::from_ref(&recipient.key),
        )
        .unwrap();
        assert_eq!(
            canonicalize(decrypted.root(), &BTreeSet::new()),
            expected,
            "{method:?}"
        );
        let value = decrypted
            .root()
            .descendants()
            .find(|element| element.name().is(Some(SAML), "AttributeValue"))
            .unwrap();
        assert_eq!(value.namespace_of("xs"), Some(XS));
    }
}

#[test]
fn only_the_recipient_decrypts_untampered_data() {
    let recipient = new_recipient();
    let other = new_recipient();
    let xml = wrapped(&encrypted(&recipient, DataEncryption::Aes256Gcm));
    assert_eq!(
        decrypted(&xml, std::slice::from_ref(&other.key)).unwrap_err(),
        XmlErrorKind::Decryption
    );
    let keys = [other.key, recipient.key];
    assert!(decrypted(&xml, &keys).is_ok());
    let data_value = xml.rfind("<xenc:CipherValue>").unwrap() + "<xenc:CipherValue>".len();
    let flipped = if xml.as_bytes()[data_value + 20] == b'A' {
        "B"
    } else {
        "A"
    };
    let tampered = [&xml[..data_value + 20], flipped, &xml[data_value + 21..]].concat();
    assert_eq!(
        decrypted(&tampered, &keys).unwrap_err(),
        XmlErrorKind::Decryption
    );
}

#[test]
fn encrypted_keys_beside_the_data_are_found() {
    let recipient = new_recipient();
    let encrypted = encrypted(&recipient, DataEncryption::Aes128Gcm);
    let key_start = encrypted.find("<xenc:EncryptedKey").unwrap();
    let key_end = encrypted.find("</xenc:EncryptedKey>").unwrap() + "</xenc:EncryptedKey>".len();
    let info_start = encrypted.find("<ds:KeyInfo").unwrap();
    let info_end = encrypted.find("</ds:KeyInfo>").unwrap() + "</ds:KeyInfo>".len();
    let beside = [
        &encrypted[..info_start],
        &encrypted[info_end..],
        &encrypted[key_start..key_end],
    ]
    .concat();
    assert!(decrypted(&wrapped(&beside), std::slice::from_ref(&recipient.key)).is_ok());
}

/// `xml` with its one encrypted key repeated to `count` keys.
fn with_encrypted_keys(xml: &str, count: usize) -> String {
    let start = xml.find("<xenc:EncryptedKey").unwrap();
    let end = xml.find("</xenc:EncryptedKey>").unwrap() + "</xenc:EncryptedKey>".len();
    [&xml[..start], &xml[start..end].repeat(count), &xml[end..]].concat()
}

#[test]
fn too_many_encrypted_keys_are_refused() {
    let recipient = new_recipient();
    let keys = std::slice::from_ref(&recipient.key);
    let xml = wrapped(&encrypted(&recipient, DataEncryption::Aes256Gcm));
    assert!(decrypted(&with_encrypted_keys(&xml, MAX_ENCRYPTED_KEYS), keys).is_ok());
    assert_eq!(
        decrypted(&with_encrypted_keys(&xml, MAX_ENCRYPTED_KEYS + 1), keys).unwrap_err(),
        XmlErrorKind::TooLarge
    );
}

#[test]
fn weak_or_mismatched_algorithms_are_refused() {
    let recipient = new_recipient();
    let keys = std::slice::from_ref(&recipient.key);
    let xml = wrapped(&encrypted(&recipient, DataEncryption::Aes256Gcm));
    for (from, to) in [
        (
            "http://www.w3.org/2009/xmlenc11#mgf1sha256",
            "http://www.w3.org/2009/xmlenc11#mgf1sha1",
        ),
        (
            "http://www.w3.org/2009/xmlenc11#rsa-oaep",
            "http://www.w3.org/2001/04/xmlenc#rsa-1_5",
        ),
        (
            "http://www.w3.org/2009/xmlenc11#aes256-gcm",
            "http://www.w3.org/2001/04/xmlenc#aes256-cbc",
        ),
    ] {
        assert_eq!(
            decrypted(&xml.replace(from, to), keys).unwrap_err(),
            XmlErrorKind::UnsupportedAlgorithm,
            "{to}"
        );
    }
    let response = parsed(KEYCLOAK_CBC);
    let container = response
        .root()
        .child_elements()
        .find(|child| child.name().is(Some(SAML), "EncryptedAssertion"))
        .unwrap();
    assert_eq!(
        decrypt_element(container, keys, &Limits::default())
            .unwrap_err()
            .kind(),
        XmlErrorKind::UnsupportedAlgorithm
    );
}
