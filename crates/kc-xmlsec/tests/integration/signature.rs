use std::collections::BTreeSet;

use kc_crypto::x509::Certificate;
use kc_crypto::{SigningKey, VerificationKey, from_base64, generate_key};
use kc_model::{KeyAlgorithm, RealmId, RealmKeyId, TenantContext, TenantId, Timestamp};
use kc_xmlsec::vocabulary::DSIG_NAMESPACE;
use kc_xmlsec::{
    Document, Element, Limits, Placement, SignatureMethod, XmlErrorKind, canonicalize, parse,
    sign_enveloped, verify_enveloped,
};

const SAML: &str = "urn:oasis:names:tc:SAML:2.0:assertion";
const PROTOCOL: &str = "urn:oasis:names:tc:SAML:2.0:protocol";
/// A response Keycloak signed with Apache Santuario (from Keycloak's `saml-core` tests).
const KEYCLOAK_RESPONSE: &str = include_str!("fixtures/keycloak-signed-response.xml");
const ISSUER: Placement<'static> = Placement::AfterFirst {
    namespace: SAML,
    local: "Issuer",
};

fn parsed(xml: &str) -> Document {
    parse(xml.as_bytes(), &Limits::default()).unwrap()
}

fn child<'a>(element: &'a Element, namespace: &str, local: &str) -> &'a Element {
    element
        .child_elements()
        .find(|child| child.name().is(Some(namespace), local))
        .unwrap()
}

fn assertion(document: &Document) -> &Element {
    child(document.root(), SAML, "Assertion")
}

/// The certificate the Keycloak response carries in `KeyInfo`.
fn keycloak_certificate(document: &Document) -> Certificate {
    let signature = child(assertion(document), DSIG_NAMESPACE, "Signature");
    let data = child(
        child(signature, DSIG_NAMESPACE, "KeyInfo"),
        DSIG_NAMESPACE,
        "X509Data",
    );
    let encoded = child(data, DSIG_NAMESPACE, "X509Certificate").text();
    Certificate::from_der(&from_base64(encoded.trim()).unwrap()).unwrap()
}

fn verified(
    document: &Document,
    element: &Element,
    key: &dyn VerificationKey,
) -> Result<(), XmlErrorKind> {
    verify_enveloped(document, element, &[key])
        .map(|verified| assert!(std::ptr::eq(verified.element(), element)))
        .map_err(|err| err.kind())
}

fn signing_key(algorithm: KeyAlgorithm) -> SigningKey {
    let realm = TenantContext::new(TenantId::generate()).realm(RealmId::generate());
    SigningKey::load(
        &generate_key(RealmKeyId::generate(), realm, algorithm, Timestamp::now()).unwrap(),
    )
    .unwrap()
}

fn unsigned_assertion(id: &str, role: &str) -> String {
    format!(
        "<saml:Assertion xmlns:saml=\"{SAML}\" ID=\"{id}\" Version=\"2.0\">\
         <saml:Issuer>https://idp.example</saml:Issuer>\
         <saml:Subject><saml:NameID>jane</saml:NameID></saml:Subject>\
         <saml:AttributeStatement><saml:Attribute Name=\"role\">\
         <saml:AttributeValue>{role}</saml:AttributeValue></saml:Attribute></saml:AttributeStatement>\
         </saml:Assertion>"
    )
}

/// `assertion` signed by `key`, in its canonical form.
fn signed(assertion: &str, key: &SigningKey, certificate: Option<&Certificate>) -> String {
    let document = parsed(assertion);
    let signed = sign_enveloped(document.root(), key, certificate, ISSUER).unwrap();
    canonicalize(&signed, &BTreeSet::new())
}

fn response(content: &str) -> String {
    format!(
        "<samlp:Response xmlns:samlp=\"{PROTOCOL}\" xmlns:saml=\"{SAML}\" ID=\"_response\">\
         <saml:Issuer>https://idp.example</saml:Issuer>{content}</samlp:Response>"
    )
}

#[test]
fn assertions_signed_by_keycloak_verify() {
    let document = parsed(KEYCLOAK_RESPONSE);
    let certificate = keycloak_certificate(&document);
    assert_eq!(
        verified(&document, assertion(&document), &certificate),
        Ok(())
    );
    assert_eq!(
        verified(&document, document.root(), &certificate),
        Err(XmlErrorKind::Unsigned)
    );
    let tampered = parsed(&KEYCLOAK_RESPONSE.replace(">manager<", ">admin<"));
    assert_eq!(
        verified(&tampered, assertion(&tampered), &certificate),
        Err(XmlErrorKind::InvalidSignature)
    );
}

#[test]
fn signatures_of_every_key_type_verify() {
    for algorithm in [
        KeyAlgorithm::Rs256,
        KeyAlgorithm::Rs512,
        KeyAlgorithm::Ps256,
        KeyAlgorithm::Es256,
        KeyAlgorithm::Es384,
        KeyAlgorithm::EdDsa,
    ] {
        let key = signing_key(algorithm);
        let public = key.public_jwk().unwrap();
        let document = parsed(&response(&signed(
            &unsigned_assertion("_a", "user"),
            &key,
            None,
        )));
        let assertion = assertion(&document);
        assert_eq!(
            verified(&document, assertion, &public),
            Ok(()),
            "{algorithm:?}"
        );
        let children: Vec<&Element> = assertion.child_elements().collect();
        assert!(children[0].name().is(Some(SAML), "Issuer"));
        assert!(children[1].name().is(Some(DSIG_NAMESPACE), "Signature"));
    }
    assert!(SignatureMethod::of_key(KeyAlgorithm::Hs256).is_none());
}

#[test]
fn only_trusted_keys_verify_and_key_info_is_ignored() {
    let key = signing_key(KeyAlgorithm::Rs256);
    let other = signing_key(KeyAlgorithm::Rs256).public_jwk().unwrap();
    let keycloak = keycloak_certificate(&parsed(KEYCLOAK_RESPONSE));
    let document = parsed(&response(&signed(
        &unsigned_assertion("_a", "user"),
        &key,
        Some(&keycloak),
    )));
    let assertion = assertion(&document);
    assert!(
        assertion
            .descendants()
            .any(|element| element.name().is(Some(DSIG_NAMESPACE), "X509Certificate"))
    );
    for untrusted in [&other as &dyn VerificationKey, &keycloak] {
        assert_eq!(
            verified(&document, assertion, untrusted),
            Err(XmlErrorKind::InvalidSignature)
        );
    }
    assert_eq!(
        verified(&document, assertion, &key.public_jwk().unwrap()),
        Ok(())
    );
}

#[test]
fn wrapped_signatures_do_not_vouch_for_other_elements() {
    let key = signing_key(KeyAlgorithm::Es256);
    let public = key.public_jwk().unwrap();
    let original = signed(&unsigned_assertion("_a", "user"), &key, None);
    let signature_start = original.find("<ds:Signature").unwrap();
    let signature_end = original.find("</ds:Signature>").unwrap() + "</ds:Signature>".len();
    let copied_signature = &original[signature_start..signature_end];
    let evil = |id: &str| {
        unsigned_assertion(id, "admin").replacen(
            "<saml:Subject>",
            &[copied_signature, "<saml:Subject>"].concat(),
            1,
        )
    };

    let other_id = parsed(&response(&evil("_evil")));
    assert_eq!(
        verified(&other_id, assertion(&other_id), &public),
        Err(XmlErrorKind::InvalidSignature)
    );
    let same_id = parsed(&response(
        &[
            "<samlp:Extensions>",
            &original,
            "</samlp:Extensions>",
            &evil("_a"),
        ]
        .concat(),
    ));
    assert_eq!(
        verified(&same_id, assertion(&same_id), &public),
        Err(XmlErrorKind::InvalidSignature)
    );
    let wrapping = unsigned_assertion("_evil", "admin").replacen(
        "<saml:Subject>",
        &[original.as_str(), "<saml:Subject>"].concat(),
        1,
    );
    let wrapped = parsed(&response(&wrapping));
    let outer = assertion(&wrapped);
    assert_eq!(
        verified(&wrapped, outer, &public),
        Err(XmlErrorKind::Unsigned)
    );
    let inner = child(outer, SAML, "Assertion");
    assert_eq!(verified(&wrapped, inner, &public), Ok(()));

    let elsewhere = parsed(&original);
    assert_eq!(
        verified(&same_id, elsewhere.root(), &public),
        Err(XmlErrorKind::InvalidSignature)
    );
}

#[test]
fn weak_or_unexpected_algorithms_and_transforms_are_refused() {
    let key = signing_key(KeyAlgorithm::Rs256);
    let public = key.public_jwk().unwrap();
    let original = signed(&unsigned_assertion("_a", "user"), &key, None);
    let refused = |xml: String| {
        let document = parsed(&xml);
        verified(&document, document.root(), &public).unwrap_err()
    };
    assert_eq!(
        refused(original.replace(
            SignatureMethod::RsaSha256.uri(),
            "http://www.w3.org/2000/09/xmldsig#rsa-sha1"
        )),
        XmlErrorKind::UnsupportedAlgorithm
    );
    assert_eq!(
        refused(original.replace(
            "http://www.w3.org/2001/04/xmlenc#sha256",
            "http://www.w3.org/2000/09/xmldsig#sha1"
        )),
        XmlErrorKind::UnsupportedAlgorithm
    );
    assert_eq!(
        refused(original.replace(
            "http://www.w3.org/2000/09/xmldsig#enveloped-signature",
            "http://www.w3.org/2001/10/xml-exc-c14n#"
        )),
        XmlErrorKind::InvalidSignature
    );
    assert_eq!(
        refused(original.replacen(
            "<ds:SignatureValue>",
            "<ds:Object></ds:Object><ds:SignatureValue>",
            1
        )),
        XmlErrorKind::InvalidSignature
    );
}
