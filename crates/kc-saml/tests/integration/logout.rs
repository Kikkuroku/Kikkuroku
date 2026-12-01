use chrono::{DateTime, TimeDelta, Utc};
use kc_crypto::{VerificationKey, base64};
use kc_model::{NameIdFormat, RequestSigning, SamlBinding, SamlSettings, X509Certificate};
use kc_saml::{
    AssertedName, LogoutNotice, LogoutRequest, NameId, Outgoing, Received, Response, SamlErrorKind,
    Status,
};
use kc_xmlsec::Limits;
use url::Url;

use crate::common::{certificate, redirect, signing_key};

const PROTOCOL: &str = "urn:oasis:names:tc:SAML:2.0:protocol";
const ASSERTION: &str = "urn:oasis:names:tc:SAML:2.0:assertion";
const ENDPOINT: &str = "https://idp.example/realms/main/protocol/saml";
const SLO: &str = "https://sp.example/slo";

fn at(text: &str) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(text).unwrap().to_utc()
}

fn request(attributes: &str, content: &str) -> String {
    format!(
        "<samlp:LogoutRequest xmlns:samlp=\"{PROTOCOL}\" xmlns:saml=\"{ASSERTION}\" \
         ID=\"_logout\" Version=\"2.0\" IssueInstant=\"2026-10-28T12:00:00Z\"{attributes}>\
         <saml:Issuer>https://sp.example/metadata</saml:Issuer>{content}</samlp:LogoutRequest>"
    )
}

const NAME_ID: &str = "<saml:NameID Format=\"urn:oasis:names:tc:SAML:2.0:nameid-format:persistent\">\
                       pairwise</saml:NameID>";

fn posted(xml: &str) -> Received {
    let message = base64(xml.as_bytes());
    Received::from_post([("SAMLRequest", message.as_str())], &Limits::default()).unwrap()
}

#[test]
fn logout_requests_are_read() {
    let xml = request(
        &format!(" Destination=\"{ENDPOINT}\" NotOnOrAfter=\"2026-10-28T12:05:00Z\""),
        &[
            NAME_ID,
            "<samlp:SessionIndex>s-1</samlp:SessionIndex>",
            "<samlp:SessionIndex> s-2 </samlp:SessionIndex>",
        ]
        .concat(),
    );
    let read = LogoutRequest::read(&posted(&xml)).unwrap();
    assert_eq!(read.id, "_logout");
    assert_eq!(read.issuer, "https://sp.example/metadata");
    assert_eq!(read.destination.as_deref(), Some(ENDPOINT));
    assert_eq!(read.not_on_or_after, Some(at("2026-10-28T12:05:00Z")));
    assert_eq!(read.name_id, "pairwise");
    assert_eq!(read.session_indexes, ["s-1", "s-2"]);

    let refused = |xml: &str| {
        LogoutRequest::read(&posted(xml))
            .map(drop)
            .map_err(|err| err.kind())
    };
    assert_eq!(
        refused(&request(
            "",
            "<saml:EncryptedID><xenc:EncryptedData xmlns:xenc=\"urn:x\"/></saml:EncryptedID>"
        )),
        Err(SamlErrorKind::Unsupported)
    );
    assert_eq!(
        refused(&request(" NotOnOrAfter=\"later\"", NAME_ID)),
        Err(SamlErrorKind::Malformed)
    );
    assert_eq!(
        refused(&request("", NAME_ID).replace("LogoutRequest", "AuthnRequest")),
        Err(SamlErrorKind::Malformed)
    );
}

#[test]
fn logout_requests_are_checked_like_authentication_requests() {
    let key = signing_key();
    let settings = SamlSettings {
        requests: RequestSigning::Required {
            certificates: vec![X509Certificate::new(base64(certificate(&key).der()))],
        },
        ..SamlSettings::new(Url::parse("https://sp.example/acs").unwrap())
    };
    let xml = request(
        &format!(" Destination=\"{ENDPOINT}\" NotOnOrAfter=\"2026-10-28T12:05:00Z\""),
        NAME_ID,
    );
    let check = |signer, now| {
        let received =
            Received::from_redirect(&redirect(&xml, None, signer), &Limits::default()).unwrap();
        LogoutRequest::read(&received)
            .and_then(|request| request.validate(&received, &settings.requests, ENDPOINT, now))
            .map(drop)
            .map_err(|err| err.kind())
    };
    let before = at("2026-10-28T12:01:00Z");
    assert_eq!(check(Some(&key), before), Ok(()));
    assert_eq!(check(None, before), Err(SamlErrorKind::Signature));
    assert_eq!(
        check(Some(&key), at("2026-10-28T12:05:00Z")),
        Err(SamlErrorKind::Malformed)
    );
}

#[test]
fn logout_requests_are_usable_only_shortly_after_they_were_issued() {
    let skew = TimeDelta::seconds(30);
    let until = |attributes: &str, now: &str| {
        LogoutRequest::read(&posted(&request(attributes, NAME_ID)))
            .unwrap()
            .usable_until(at(now), skew)
            .map_err(|err| err.kind())
    };
    let recent_until = Ok(at("2026-10-28T12:05:30Z"));
    assert_eq!(until("", "2026-10-28T12:04:00Z"), recent_until);
    assert_eq!(until("", "2026-10-28T11:59:40Z"), recent_until);
    assert_eq!(
        until(
            " NotOnOrAfter=\"2026-10-28T12:01:00Z\"",
            "2026-10-28T12:00:10Z"
        ),
        Ok(at("2026-10-28T12:01:00Z"))
    );
    for stale_or_early in ["2026-10-28T11:59:00Z", "2026-10-28T12:10:00Z"] {
        assert_eq!(until("", stale_or_early), Err(SamlErrorKind::Malformed));
    }
}

#[test]
fn notices_to_identity_providers_give_back_their_name() {
    let destination = Url::parse(SLO).unwrap();
    let name_id = AssertedName {
        format: Some("urn:example:custom".to_owned()),
        name_qualifier: Some("https://idp.example".to_owned()),
        sp_name_qualifier: Some(ENDPOINT.to_owned()),
        value: "jane".to_owned(),
    };
    let notes = name_id.notes().collect();
    assert_eq!(AssertedName::from_notes(&notes), Some(name_id.clone()));
    let notice = LogoutNotice {
        id: "ID_notice",
        issuer: ENDPOINT,
        destination: &destination,
        issued_at: Utc::now(),
        name_id: &name_id,
        session_index: None,
    };
    let Outgoing::Redirect { location } = notice
        .send(None, SamlBinding::HttpRedirect, Some("state"))
        .unwrap()
    else {
        panic!("a redirect")
    };
    let received = Received::from_redirect(location.query().unwrap(), &Limits::default()).unwrap();
    assert!(!received.is_signed());
    assert_eq!(received.relay_state(), Some("state"));
    let request = received.document().root();
    let sent = request
        .child_elements()
        .find(|child| child.name().is(Some(ASSERTION), "NameID"))
        .unwrap();
    assert_eq!(
        ["Format", "NameQualifier", "SPNameQualifier"].map(|name| sent.attribute(None, name)),
        [
            Some("urn:example:custom"),
            Some("https://idp.example"),
            Some(ENDPOINT)
        ]
    );
    assert_eq!(sent.text(), "jane");
    assert_eq!(
        LogoutRequest::read(&received).unwrap().session_indexes,
        Vec::<String>::new()
    );
}

#[test]
fn notices_and_responses_are_signed_for_the_provider() {
    let key = signing_key();
    let trusted = certificate(&key);
    let destination = Url::parse(SLO).unwrap();
    let name_id = NameId {
        format: NameIdFormat::Transient,
        value: "t-1".to_owned(),
    };
    let notice = LogoutNotice {
        id: "ID_notice",
        issuer: ENDPOINT,
        destination: &destination,
        issued_at: Utc::now(),
        name_id: &AssertedName::from(&name_id),
        session_index: Some("session-1"),
    };
    let Outgoing::Redirect { location } = notice
        .send(Some(&key), SamlBinding::HttpRedirect, None)
        .unwrap()
    else {
        panic!("a redirect")
    };
    assert!(location.as_str().starts_with(SLO));
    let received = Received::from_redirect(location.query().unwrap(), &Limits::default()).unwrap();
    assert!(
        received
            .verified(&[&trusted as &dyn VerificationKey])
            .is_ok()
    );
    let read = LogoutRequest::read(&received).unwrap();
    assert_eq!(
        (
            read.id.as_str(),
            read.issuer.as_str(),
            read.destination.as_deref()
        ),
        ("ID_notice", ENDPOINT, Some(SLO))
    );
    assert_eq!(
        (read.name_id.as_str(), read.session_indexes.as_slice()),
        ("t-1", ["session-1".to_owned()].as_slice())
    );
    assert_eq!(
        received.document().root().attribute(None, "Reason"),
        Some("urn:oasis:names:tc:SAML:2.0:logout:user")
    );
    let Outgoing::Post { fields, .. } = notice
        .send(Some(&key), SamlBinding::HttpPost, None)
        .unwrap()
    else {
        panic!("a form")
    };
    let fields: Vec<(&str, &str)> = fields
        .iter()
        .map(|(name, value)| (*name, value.as_str()))
        .collect();
    let posted = Received::from_post(fields, &Limits::default()).unwrap();
    assert!(posted.verified(&[&trusted as &dyn VerificationKey]).is_ok());

    let response = Response {
        id: "ID_response",
        issuer: ENDPOINT,
        destination: &destination,
        in_response_to: Some("_logout"),
        issued_at: Utc::now() + TimeDelta::seconds(1),
        status: &Status::Success,
    };
    let Outgoing::Redirect { location } = response
        .send_logout(Some(&key), SamlBinding::HttpRedirect, Some("state"))
        .unwrap()
    else {
        panic!("a redirect")
    };
    let received = Received::from_redirect(location.query().unwrap(), &Limits::default()).unwrap();
    assert_eq!(received.relay_state(), Some("state"));
    let root = received
        .verified(&[&trusted as &dyn VerificationKey])
        .unwrap();
    assert!(root.name().is(Some(PROTOCOL), "LogoutResponse"));
    assert_eq!(root.attribute(None, "InResponseTo"), Some("_logout"));
}
