use chrono::{DateTime, TimeDelta, Utc};
use kc_crypto::{DecryptionKey, SigningKey, VerificationKey, base64, from_base64url, generate_key};
use kc_model::{
    AssertionCipher, AssertionEncryption, AttributeNameFormat, AttributeValues, KeyAlgorithm,
    KeyMaterial, NameIdFormat, RealmId, RealmKeyId, SamlAttribute, SamlBinding, SignedParts,
    TenantContext, TenantId, X509Certificate,
};
use kc_saml::{
    Assertion, Authentication, MappedAttribute, NameId, Outgoing, Protection, Received, Response,
    Status, StatusCode, StatusDetail,
};
use kc_xmlsec::vocabulary::DSIG_NAMESPACE;
use kc_xmlsec::{Element, Limits, decrypt_element, verify_enveloped};
use url::Url;

use crate::common::{certificate, signing_key};

const PROTOCOL: &str = "urn:oasis:names:tc:SAML:2.0:protocol";
const ASSERTION: &str = "urn:oasis:names:tc:SAML:2.0:assertion";
const IDP: &str = "https://idp.example/realms/main";
const SP: &str = "https://sp.example/metadata";
const ACS: &str = "https://sp.example/acs";

fn issued_at() -> DateTime<Utc> {
    DateTime::parse_from_rfc3339("2026-10-28T12:00:00Z")
        .unwrap()
        .to_utc()
}

fn child<'a>(element: &'a Element, namespace: &str, local: &str) -> &'a Element {
    element
        .child_elements()
        .find(|child| child.name().is(Some(namespace), local))
        .unwrap_or_else(|| panic!("{local} in {}", element.name().local()))
}

fn has_signature(element: &Element) -> bool {
    element
        .child_elements()
        .any(|child| child.name().is(Some(DSIG_NAMESPACE), "Signature"))
}

struct Login {
    destination: Url,
    name_id: NameId,
    authentication: Authentication,
    attributes: Vec<MappedAttribute>,
}

fn login() -> Login {
    Login {
        destination: Url::parse(ACS).unwrap(),
        name_id: NameId {
            format: NameIdFormat::EmailAddress,
            value: "alice@example.com".to_owned(),
        },
        authentication: Authentication {
            at: issued_at() - TimeDelta::minutes(5),
            session_index: "session-1".to_owned(),
            session_expires_at: Some(issued_at() + TimeDelta::hours(10)),
            context: "urn:oasis:names:tc:SAML:2.0:ac:classes:Password".to_owned(),
        },
        attributes: vec![MappedAttribute {
            attribute: SamlAttribute {
                name: "urn:oid:0.9.2342.19200300.100.1.3".to_owned(),
                friendly_name: Some("mail".to_owned()),
                name_format: AttributeNameFormat::Uri,
                values: AttributeValues::OneAttribute,
            },
            values: vec!["alice@example.com".to_owned(), "a&b@example.com".to_owned()],
        }],
    }
}

fn respond(
    login: &Login,
    status: &Status,
    with_assertion: bool,
    protection: &Protection<'_>,
    binding: SamlBinding,
) -> Outgoing {
    let response = Response {
        id: "ID_response",
        issuer: IDP,
        destination: &login.destination,
        in_response_to: Some("_request"),
        issued_at: issued_at(),
        status,
    };
    let assertion = Assertion {
        id: "ID_assertion",
        audience: SP,
        subject: &login.name_id,
        lifespan: TimeDelta::minutes(5),
        one_time_use: true,
        authentication: Some(&login.authentication),
        attributes: &login.attributes,
    };
    response
        .send(
            with_assertion.then_some(&assertion),
            protection,
            binding,
            Some("state"),
        )
        .unwrap()
}

/// The response a POST form carries, read back as a provider would.
fn posted(outgoing: Outgoing) -> Received {
    let Outgoing::Post { action, fields } = outgoing else {
        panic!("a POST form")
    };
    assert_eq!(action.as_str(), ACS);
    let fields: Vec<(&str, &str)> = fields
        .iter()
        .map(|(name, value)| (*name, value.as_str()))
        .collect();
    Received::from_post(fields, &Limits::default()).unwrap()
}

#[test]
fn successful_responses_carry_a_signed_assertion() {
    let key = signing_key();
    let trusted = certificate(&key);
    let login = login();
    let protection = Protection {
        signed: SignedParts::ResponseAndAssertions,
        key: &key,
        encryption: &AssertionEncryption::Disabled,
    };
    let received = posted(respond(
        &login,
        &Status::Success,
        true,
        &protection,
        SamlBinding::HttpPost,
    ));
    assert_eq!(received.relay_state(), Some("state"));
    let response = received
        .verified(&[&trusted as &dyn VerificationKey])
        .unwrap();
    assert!(response.name().is(Some(PROTOCOL), "Response"));
    for (name, value) in [
        ("ID", "ID_response"),
        ("Version", "2.0"),
        ("IssueInstant", "2026-10-28T12:00:00Z"),
        ("Destination", ACS),
        ("InResponseTo", "_request"),
    ] {
        assert_eq!(response.attribute(None, name), Some(value), "{name}");
    }
    let order: Vec<&str> = response
        .child_elements()
        .map(|child| child.name().local())
        .collect();
    assert_eq!(order, ["Issuer", "Signature", "Status", "Assertion"]);
    assert_eq!(child(response, ASSERTION, "Issuer").text(), IDP);
    assert_eq!(
        child(child(response, PROTOCOL, "Status"), PROTOCOL, "StatusCode").attribute(None, "Value"),
        Some("urn:oasis:names:tc:SAML:2.0:status:Success")
    );

    let assertion = child(response, ASSERTION, "Assertion");
    let verified = verify_enveloped(received.document(), assertion, &[&trusted]).unwrap();
    assert_eq!(
        verified.element().attribute(None, "ID"),
        Some("ID_assertion")
    );
    let order: Vec<&str> = assertion
        .child_elements()
        .map(|child| child.name().local())
        .collect();
    assert_eq!(
        order,
        [
            "Issuer",
            "Signature",
            "Subject",
            "Conditions",
            "AuthnStatement",
            "AttributeStatement"
        ]
    );
    check_subject(assertion);
    check_conditions(assertion);
    check_statements(assertion);
}

fn check_subject(assertion: &Element) {
    let subject = child(assertion, ASSERTION, "Subject");
    let name_id = child(subject, ASSERTION, "NameID");
    assert_eq!(
        (name_id.attribute(None, "Format"), name_id.text().as_str()),
        (
            Some("urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress"),
            "alice@example.com"
        )
    );
    let confirmation = child(subject, ASSERTION, "SubjectConfirmation");
    assert_eq!(
        confirmation.attribute(None, "Method"),
        Some("urn:oasis:names:tc:SAML:2.0:cm:bearer")
    );
    let data = child(confirmation, ASSERTION, "SubjectConfirmationData");
    assert_eq!(
        [
            data.attribute(None, "InResponseTo"),
            data.attribute(None, "NotOnOrAfter"),
            data.attribute(None, "Recipient")
        ],
        [Some("_request"), Some("2026-10-28T12:05:00Z"), Some(ACS)]
    );
}

fn check_conditions(assertion: &Element) {
    let conditions = child(assertion, ASSERTION, "Conditions");
    assert_eq!(
        [
            conditions.attribute(None, "NotBefore"),
            conditions.attribute(None, "NotOnOrAfter")
        ],
        [Some("2026-10-28T12:00:00Z"), Some("2026-10-28T12:05:00Z")]
    );
    assert_eq!(
        child(
            child(conditions, ASSERTION, "AudienceRestriction"),
            ASSERTION,
            "Audience"
        )
        .text(),
        SP
    );
    child(conditions, ASSERTION, "OneTimeUse");
}

fn check_statements(assertion: &Element) {
    let statement = child(assertion, ASSERTION, "AuthnStatement");
    assert_eq!(
        [
            statement.attribute(None, "AuthnInstant"),
            statement.attribute(None, "SessionIndex"),
            statement.attribute(None, "SessionNotOnOrAfter")
        ],
        [
            Some("2026-10-28T11:55:00Z"),
            Some("session-1"),
            Some("2026-10-28T22:00:00Z")
        ]
    );
    assert_eq!(
        child(
            child(statement, ASSERTION, "AuthnContext"),
            ASSERTION,
            "AuthnContextClassRef"
        )
        .text(),
        "urn:oasis:names:tc:SAML:2.0:ac:classes:Password"
    );
    let attribute = child(
        child(assertion, ASSERTION, "AttributeStatement"),
        ASSERTION,
        "Attribute",
    );
    assert_eq!(
        [
            attribute.attribute(None, "Name"),
            attribute.attribute(None, "NameFormat"),
            attribute.attribute(None, "FriendlyName")
        ],
        [
            Some("urn:oid:0.9.2342.19200300.100.1.3"),
            Some("urn:oasis:names:tc:SAML:2.0:attrname-format:uri"),
            Some("mail")
        ]
    );
    let values: Vec<String> = attribute.child_elements().map(Element::text).collect();
    assert_eq!(values, ["alice@example.com", "a&b@example.com"]);
}

#[test]
fn encrypted_assertions_decrypt_for_the_provider_only() {
    let key = signing_key();
    let realm = TenantContext::new(TenantId::generate()).realm(RealmId::generate());
    let provider_key = generate_key(
        RealmKeyId::generate(),
        realm,
        KeyAlgorithm::Rs256,
        Utc::now(),
    )
    .unwrap();
    let provider_certificate = SigningKey::load(&provider_key)
        .unwrap()
        .certificate()
        .unwrap()
        .clone();
    let KeyMaterial::Pkcs8(der) = &provider_key.material else {
        panic!("RSA keys are PKCS #8")
    };
    let decryption = DecryptionKey::from_pkcs8(&from_base64url(der.expose()).unwrap()).unwrap();
    let encryption = AssertionEncryption::Enabled {
        certificate: X509Certificate::new(base64(provider_certificate.der())),
        method: AssertionCipher::Aes128Gcm,
    };
    let protection = Protection {
        signed: SignedParts::Assertions,
        key: &key,
        encryption: &encryption,
    };
    let received = posted(respond(
        &login(),
        &Status::Success,
        true,
        &protection,
        SamlBinding::HttpPost,
    ));
    assert!(!received.is_signed());
    let response = received.document().root();
    let container = child(response, ASSERTION, "EncryptedAssertion");
    assert!(
        response
            .child_elements()
            .all(|child| !child.name().is(Some(ASSERTION), "Assertion"))
    );
    let decrypted = decrypt_element(
        container,
        std::slice::from_ref(&decryption),
        &Limits::default(),
    )
    .unwrap();
    let assertion = decrypted.root();
    assert!(assertion.name().is(Some(ASSERTION), "Assertion"));
    assert!(has_signature(assertion));
    assert!(verify_enveloped(&decrypted, assertion, &[&certificate(&key)]).is_ok());
}

#[test]
fn redirect_responses_are_signed_in_the_query() {
    let key = signing_key();
    let trusted = certificate(&key);
    let login = Login {
        destination: Url::parse("https://sp.example/acs?tenant=a").unwrap(),
        ..login()
    };
    let protection = Protection {
        signed: SignedParts::Response,
        key: &key,
        encryption: &AssertionEncryption::Disabled,
    };
    let Outgoing::Redirect { location } = respond(
        &login,
        &Status::Success,
        true,
        &protection,
        SamlBinding::HttpRedirect,
    ) else {
        panic!("a redirect")
    };
    assert_eq!(
        (location.host_str(), location.path()),
        (Some("sp.example"), "/acs")
    );
    let query = location.query().unwrap();
    assert!(query.starts_with("tenant=a&SAMLResponse="), "{query}");
    let received = Received::from_redirect(query, &Limits::default()).unwrap();
    assert_eq!(received.relay_state(), Some("state"));
    let response = received
        .verified(&[&trusted as &dyn VerificationKey])
        .unwrap();
    assert!(!has_signature(response));
    assert!(!has_signature(child(response, ASSERTION, "Assertion")));
}

#[test]
fn failed_requests_get_their_status_only() {
    let key = signing_key();
    let status = Status::Failure {
        code: StatusCode::Responder,
        detail: Some(StatusDetail::NoPassive),
        message: Some("the user is not signed in".to_owned()),
    };
    let protection = Protection {
        signed: SignedParts::Assertions,
        key: &key,
        encryption: &AssertionEncryption::Disabled,
    };
    let received = posted(respond(
        &login(),
        &status,
        false,
        &protection,
        SamlBinding::HttpPost,
    ));
    assert!(!received.is_signed());
    let response = received.document().root();
    let order: Vec<&str> = response
        .child_elements()
        .map(|child| child.name().local())
        .collect();
    assert_eq!(order, ["Issuer", "Status"]);
    let status = child(response, PROTOCOL, "Status");
    let code = child(status, PROTOCOL, "StatusCode");
    assert_eq!(
        code.attribute(None, "Value"),
        Some("urn:oasis:names:tc:SAML:2.0:status:Responder")
    );
    assert_eq!(
        child(code, PROTOCOL, "StatusCode").attribute(None, "Value"),
        Some("urn:oasis:names:tc:SAML:2.0:status:NoPassive")
    );
    assert_eq!(
        child(status, PROTOCOL, "StatusMessage").text(),
        "the user is not signed in"
    );
}
