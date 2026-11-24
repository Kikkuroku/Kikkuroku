use chrono::{DateTime, TimeDelta, Utc};
use kc_crypto::x509::Certificate;
use kc_crypto::{DecryptionKey, SigningKey, generate_key};
use kc_model::{
    AssertionCipher, AssertionEncryption, AttributeNameFormat, AttributeValues,
    EncryptionAlgorithm, NameIdFormat, ProviderSignatures, RealmId, RealmKeyId, SamlAttribute,
    SamlBinding, SignedParts, TenantContext, TenantId, X509Certificate,
};
use kc_saml::{
    Assertion, Authentication, AuthnRequest, ExpectedResponse, MappedAttribute, NameId, Outgoing,
    Protection, Received, Response, SamlErrorKind, SignOnRequest, Status, StatusCode, StatusDetail,
};
use kc_xmlsec::{Limits, serialize};
use url::Url;

use crate::common::{certificate, signing_key};

const IDP: &str = "https://idp.example/saml";
const REALM: &str = "https://auth.example/realms/main";
const ACS: &str = "https://auth.example/realms/main/broker/saml/endpoint";
const SSO: &str = "https://idp.example/sso";
/// The end of the last cipher value, the encrypted assertion's, and how far before it a
/// character of the ciphertext is changed.
const CIPHER_VALUE_CLOSE: &str = "</xenc:CipherValue>";
const CORRUPTED_FROM_END: usize = 8;
const REQUEST_ID: &str = "ID_request";

pub(crate) fn issued_at() -> DateTime<Utc> {
    DateTime::parse_from_rfc3339("2026-10-28T12:00:00Z")
        .unwrap()
        .to_utc()
}

pub(crate) struct Idp {
    key: SigningKey,
    trusted: Certificate,
}

pub(crate) fn idp() -> Idp {
    let key = signing_key();
    let trusted = certificate(&key);
    Idp { key, trusted }
}

/// The provider's response to the realm's request, signed as `signed` says.
pub(crate) fn answered(
    idp: &Idp,
    signed: SignedParts,
    status: &Status,
    change: impl Fn(&str) -> String,
) -> Received {
    answered_with(
        idp,
        signed,
        &AssertionEncryption::Disabled,
        status,
        Some(REQUEST_ID),
        change,
    )
}

/// The provider's response to the request `in_response_to` (none for one the provider sends
/// unasked), signed as `signed` says, its assertion encrypted as `encryption` says.
fn answered_with(
    idp: &Idp,
    signed: SignedParts,
    encryption: &AssertionEncryption,
    status: &Status,
    in_response_to: Option<&str>,
    change: impl Fn(&str) -> String,
) -> Received {
    let destination = Url::parse(ACS).unwrap();
    let name_id = NameId {
        format: NameIdFormat::Persistent,
        value: "pairwise-1".to_owned(),
    };
    let authentication = Authentication {
        at: issued_at(),
        session_index: "idp-session".to_owned(),
        session_expires_at: None,
        context: "urn:oasis:names:tc:SAML:2.0:ac:classes:Password".to_owned(),
    };
    let attributes = [MappedAttribute {
        attribute: SamlAttribute {
            name: "mail".to_owned(),
            friendly_name: Some("email".to_owned()),
            name_format: AttributeNameFormat::Basic,
            values: AttributeValues::OneAttribute,
        },
        values: vec!["jane@idp.example".to_owned()],
    }];
    let response = Response {
        id: "ID_response",
        issuer: IDP,
        destination: &destination,
        in_response_to,
        issued_at: issued_at(),
        status,
    };
    let assertion = Assertion {
        id: "ID_assertion",
        audience: REALM,
        subject: &name_id,
        lifespan: TimeDelta::minutes(5),
        one_time_use: false,
        authentication: Some(&authentication),
        attributes: &attributes,
    };
    let protection = Protection {
        signed,
        key: &idp.key,
        encryption,
    };
    let Outgoing::Post { fields, .. } = response
        .send(
            matches!(status, Status::Success).then_some(&assertion),
            &protection,
            SamlBinding::HttpPost,
            None,
        )
        .unwrap()
    else {
        panic!("a form")
    };
    let encoded = &fields[0].1;
    let xml = String::from_utf8(kc_crypto::from_base64(encoded).unwrap()).unwrap();
    let changed = kc_crypto::base64(change(&xml).as_bytes());
    Received::from_post([("SAMLResponse", changed.as_str())], &Limits::default()).unwrap()
}

pub(crate) fn expected(
    idp: &Idp,
    signatures: ProviderSignatures,
    now: DateTime<Utc>,
) -> ExpectedResponse<'_> {
    ExpectedResponse {
        issuer: IDP,
        audience: REALM,
        recipient: ACS,
        in_response_to: REQUEST_ID,
        certificates: std::slice::from_ref(&idp.trusted),
        signatures,
        now,
        clock_skew: TimeDelta::seconds(30),
        decryption: &[],
        encrypted: false,
    }
}

fn kind(result: Result<kc_saml::AssertedUser, kc_saml::SamlError>) -> SamlErrorKind {
    result.unwrap_err().kind()
}

#[test]
fn responses_vouch_for_their_subject() {
    let idp = idp();
    let received = answered(&idp, SignedParts::Response, &Status::Success, str::to_owned);
    let now = issued_at() + TimeDelta::minutes(1);
    let user = expected(&idp, ProviderSignatures::ResponseOrAssertion, now)
        .asserted(&received)
        .unwrap();
    let name_id = user.name_id.unwrap();
    assert_eq!(name_id.value, "pairwise-1");
    assert_eq!(
        name_id.format.as_deref(),
        Some("urn:oasis:names:tc:SAML:2.0:nameid-format:persistent")
    );
    assert_eq!(user.session_index.as_deref(), Some("idp-session"));
    assert_eq!(user.attributes.len(), 1);
    assert_eq!(user.attributes[0].name, "mail");
    assert_eq!(user.attributes[0].friendly_name.as_deref(), Some("email"));
    assert_eq!(user.attributes[0].values, ["jane@idp.example"]);
}

#[test]
fn signatures_are_those_the_provider_gives() {
    let idp = idp();
    let now = issued_at() + TimeDelta::minutes(1);
    let response_only = answered(&idp, SignedParts::Response, &Status::Success, str::to_owned);
    let assertions_only = answered(
        &idp,
        SignedParts::Assertions,
        &Status::Success,
        str::to_owned,
    );
    let both = answered(
        &idp,
        SignedParts::ResponseAndAssertions,
        &Status::Success,
        str::to_owned,
    );
    let check = |signatures, received: &Received| {
        expected(&idp, signatures, now)
            .asserted(received)
            .map(drop)
            .map_err(|err| err.kind())
    };
    assert_eq!(
        check(ProviderSignatures::ResponseOrAssertion, &assertions_only),
        Ok(())
    );
    assert_eq!(
        check(ProviderSignatures::Assertion, &response_only),
        Err(SamlErrorKind::Signature)
    );
    assert_eq!(
        check(ProviderSignatures::Assertion, &assertions_only),
        Ok(())
    );
    assert_eq!(
        check(ProviderSignatures::ResponseAndAssertion, &response_only),
        Err(SamlErrorKind::Signature)
    );
    assert_eq!(
        check(ProviderSignatures::ResponseAndAssertion, &both),
        Ok(())
    );
    let stranger = self::idp();
    let foreign = answered(
        &stranger,
        SignedParts::Response,
        &Status::Success,
        str::to_owned,
    );
    assert_eq!(
        check(ProviderSignatures::ResponseOrAssertion, &foreign),
        Err(SamlErrorKind::Signature)
    );
    let tampered = answered(&idp, SignedParts::Response, &Status::Success, |xml| {
        xml.replace("pairwise-1", "pairwise-2")
    });
    assert_eq!(
        check(ProviderSignatures::ResponseOrAssertion, &tampered),
        Err(SamlErrorKind::Signature)
    );
    let wrapped = answered(&idp, SignedParts::Assertions, &Status::Success, |xml| {
        let start = xml.find("<saml:Assertion").unwrap();
        let end = xml.find("</saml:Assertion>").unwrap() + "</saml:Assertion>".len();
        let copy = xml[start..end].replace("ID_assertion", "ID_evil");
        [&xml[..end], &copy, &xml[end..]].concat()
    });
    assert_eq!(
        check(ProviderSignatures::Assertion, &wrapped),
        Err(SamlErrorKind::Malformed)
    );
}

/// An assertion the provider signed unasked, put in an unsigned response naming the realm's
/// request, as one taken from elsewhere would be.
#[test]
fn assertions_naming_no_request_are_refused_whatever_wraps_them() {
    const RESPONSE_START: &str = "<samlp:Response ";
    let idp = idp();
    let now = issued_at() + TimeDelta::minutes(1);
    let wrapped = answered_with(
        &idp,
        SignedParts::Assertions,
        &AssertionEncryption::Disabled,
        &Status::Success,
        None,
        |xml| {
            assert!(xml.contains(RESPONSE_START));
            xml.replacen(
                RESPONSE_START,
                &format!("{RESPONSE_START}InResponseTo=\"{REQUEST_ID}\" "),
                1,
            )
        },
    );
    assert_eq!(
        kind(expected(&idp, ProviderSignatures::ResponseOrAssertion, now).asserted(&wrapped)),
        SamlErrorKind::Malformed
    );
}

#[test]
fn responses_for_others_or_out_of_time_are_refused() {
    let idp = idp();
    let now = issued_at() + TimeDelta::minutes(1);
    let check = |received: &Received, now| {
        expected(&idp, ProviderSignatures::ResponseOrAssertion, now)
            .asserted(received)
            .map(drop)
            .map_err(|err| err.kind())
    };
    let plain = answered(
        &idp,
        SignedParts::Assertions,
        &Status::Success,
        str::to_owned,
    );
    assert_eq!(check(&plain, issued_at() + TimeDelta::seconds(320)), Ok(()));
    assert_eq!(
        check(&plain, issued_at() + TimeDelta::minutes(6)),
        Err(SamlErrorKind::Malformed)
    );
    assert_eq!(
        check(&plain, issued_at() - TimeDelta::minutes(1)),
        Err(SamlErrorKind::Malformed)
    );
    for change in [
        ("ID_request", "ID_other"),
        (
            "<saml:Audience>https://auth.example/realms/main<",
            "<saml:Audience>https://other.example<",
        ),
        (
            "Recipient=\"https://auth.example",
            "Recipient=\"https://other.example",
        ),
        (
            "<saml:Issuer>https://idp.example/saml</saml:Issuer><ds:Signature",
            "<saml:Issuer>https://evil.example</saml:Issuer><ds:Signature",
        ),
    ] {
        let changed = answered(&idp, SignedParts::Assertions, &Status::Success, |xml| {
            xml.replace(change.0, change.1)
        });
        assert_ne!(check(&changed, now), Ok(()), "{}", change.0);
    }
    let failed = Status::Failure {
        code: StatusCode::Responder,
        detail: Some(StatusDetail::AuthnFailed),
        message: None,
    };
    let refused = answered(&idp, SignedParts::Response, &failed, str::to_owned);
    assert_eq!(
        kind(expected(&idp, ProviderSignatures::ResponseOrAssertion, now).asserted(&refused)),
        SamlErrorKind::Denied
    );
    let encrypted = answered(&idp, SignedParts::Assertions, &Status::Success, |xml| {
        xml.replace(
            "<saml:Assertion ",
            "<saml:EncryptedAssertion xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\"><x/></saml:EncryptedAssertion><saml:Assertion ",
        )
    });
    assert_eq!(check(&encrypted, now), Err(SamlErrorKind::Malformed));
}

#[test]
fn sign_on_requests_ask_for_posted_responses() {
    let key = signing_key();
    let destination = Url::parse(SSO).unwrap();
    let consumer = Url::parse(ACS).unwrap();
    let request = SignOnRequest {
        id: REQUEST_ID,
        issuer: REALM,
        destination: &destination,
        issued_at: issued_at(),
        assertion_consumer: &consumer,
        name_id: Some(NameIdFormat::EmailAddress),
        force_authn: true,
    };
    let Outgoing::Redirect { location } = request
        .send(Some(&key), SamlBinding::HttpRedirect, Some("state-1"))
        .unwrap()
    else {
        panic!("a redirect")
    };
    assert!(location.as_str().starts_with(SSO));
    let received = Received::from_redirect(location.query().unwrap(), &Limits::default()).unwrap();
    assert_eq!(received.relay_state(), Some("state-1"));
    assert!(
        received
            .verified(&[&certificate(&key) as &dyn kc_crypto::VerificationKey])
            .is_ok()
    );
    let read = AuthnRequest::read(&received).unwrap();
    assert_eq!(read.id, REQUEST_ID);
    assert_eq!(read.issuer, REALM);
    assert_eq!(read.destination.as_deref(), Some(SSO));
    assert_eq!(read.consumer.as_ref().map(Url::as_str), Some(ACS));
    assert_eq!(read.protocol_binding, Some(SamlBinding::HttpPost));
    assert_eq!(
        read.name_id_format.as_deref(),
        Some("urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress")
    );
    assert!(read.force_authn && !read.is_passive);
}

#[test]
fn encrypted_assertions_are_decrypted_with_the_realms_keys() {
    let idp = idp();
    let now = issued_at() + TimeDelta::minutes(1);
    let realm_key = |_| {
        let realm = TenantContext::new(TenantId::generate()).realm(RealmId::generate());
        let stored = generate_key(
            RealmKeyId::generate(),
            realm,
            EncryptionAlgorithm::RsaOaep,
            Utc::now(),
        )
        .unwrap();
        DecryptionKey::load(&stored).unwrap()
    };
    let [ours, theirs] = [0, 1].map(realm_key);
    let encryption = AssertionEncryption::Enabled {
        certificate: X509Certificate::new(kc_crypto::base64(ours.certificate().unwrap().der())),
        method: AssertionCipher::Aes256Gcm,
    };
    let check = |received: &Received, decryption: &[DecryptionKey], encrypted| {
        ExpectedResponse {
            decryption,
            encrypted,
            ..expected(&idp, ProviderSignatures::ResponseOrAssertion, now)
        }
        .asserted(received)
        .map(|user| user.name_id.map(|name| name.value))
        .map_err(|err| err.kind())
    };
    for signed in [SignedParts::Assertions, SignedParts::Response] {
        let received = answered_with(
            &idp,
            signed,
            &encryption,
            &Status::Success,
            Some(REQUEST_ID),
            str::to_owned,
        );
        assert!(serialize(received.document().root()).contains("EncryptedAssertion"));
        let decryption = std::slice::from_ref(&ours);
        assert_eq!(
            check(&received, decryption, true),
            Ok(Some("pairwise-1".to_owned())),
            "{signed:?}"
        );
        assert_eq!(
            check(&received, decryption, false),
            Ok(Some("pairwise-1".to_owned()))
        );
        assert_eq!(
            check(&received, std::slice::from_ref(&theirs), true),
            Err(SamlErrorKind::Malformed)
        );
    }
    let plain = answered(
        &idp,
        SignedParts::Assertions,
        &Status::Success,
        str::to_owned,
    );
    assert_eq!(
        check(&plain, std::slice::from_ref(&ours), true),
        Err(SamlErrorKind::Malformed)
    );
    let corrupted = answered_with(
        &idp,
        SignedParts::Assertions,
        &encryption,
        &Status::Success,
        Some(REQUEST_ID),
        |xml| {
            let at = xml.rfind(CIPHER_VALUE_CLOSE).unwrap() - CORRUPTED_FROM_END;
            let flipped = if &xml[at..=at] == "A" { "B" } else { "A" };
            [&xml[..at], flipped, &xml[at + 1..]].concat()
        },
    );
    assert_eq!(
        check(&corrupted, std::slice::from_ref(&ours), false),
        Err(SamlErrorKind::Malformed)
    );
    let unsigned_response = ExpectedResponse {
        decryption: std::slice::from_ref(&ours),
        ..expected(&idp, ProviderSignatures::ResponseAndAssertion, now)
    }
    .asserted(&corrupted);
    assert_eq!(kind(unsigned_response), SamlErrorKind::Signature);
}
