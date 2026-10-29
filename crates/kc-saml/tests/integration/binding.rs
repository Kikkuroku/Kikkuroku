use chrono::Utc;
use kc_crypto::x509::Certificate;
use kc_crypto::{SigningKey, VerificationKey, base64, generate_key};
use kc_model::{KeyAlgorithm, RealmId, RealmKeyId, SamlBinding, TenantContext, TenantId};
use kc_saml::{MessageKind, Received, SamlErrorKind};
use kc_xmlsec::{Limits, Placement, parse, serialize, sign_enveloped};
use miniz_oxide::deflate::compress_to_vec;
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};

const REQUEST: &str = "<samlp:AuthnRequest xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" \
                       ID=\"_request\" Version=\"2.0\" IssueInstant=\"2026-10-28T12:00:00Z\"/>";
const RSA_SHA256: &str = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";
const RSA_SHA1: &str = "http://www.w3.org/2000/09/xmldsig#rsa-sha1";
const DEFLATE_LEVEL: u8 = 6;

fn signing_key() -> SigningKey {
    let realm = TenantContext::new(TenantId::generate()).realm(RealmId::generate());
    let key = generate_key(
        RealmKeyId::generate(),
        realm,
        KeyAlgorithm::Rs256,
        Utc::now(),
    )
    .unwrap();
    SigningKey::load(&key).unwrap()
}

fn certificate(key: &SigningKey) -> Certificate {
    key.certificate().unwrap().clone()
}

fn encoded(value: &str) -> String {
    utf8_percent_encode(value, NON_ALPHANUMERIC).to_string()
}

fn deflated(xml: &str) -> String {
    encoded(&base64(&compress_to_vec(xml.as_bytes(), DEFLATE_LEVEL)))
}

/// `SAMLRequest`, the relay state and, with a key, `SigAlg` and `Signature`.
fn redirect(xml: &str, relay_state: Option<&str>, key: Option<&SigningKey>) -> String {
    let unsigned = [
        Some(format!("SAMLRequest={}", deflated(xml))),
        relay_state.map(|relay_state| format!("RelayState={relay_state}")),
    ]
    .into_iter()
    .flatten()
    .collect::<Vec<_>>()
    .join("&");
    match key {
        None => unsigned,
        Some(key) => {
            let signed = format!("{unsigned}&SigAlg={}", encoded(RSA_SHA256));
            let signature = base64(&key.sign(signed.as_bytes()).unwrap());
            format!("{signed}&Signature={}", encoded(&signature))
        }
    }
}

fn refusal(result: Result<Received, kc_saml::SamlError>) -> SamlErrorKind {
    result.unwrap_err().kind()
}

#[test]
fn redirect_messages_inflate_and_verify_by_their_query() {
    let key = signing_key();
    let query = redirect(REQUEST, Some("back+to%20page%2F1"), Some(&key));
    let received = Received::from_redirect(&query, &Limits::default()).unwrap();
    assert_eq!(received.kind(), MessageKind::Request);
    assert_eq!(received.binding(), SamlBinding::HttpRedirect);
    assert_eq!(received.relay_state(), Some("back to page/1"));
    assert_eq!(received.document().root().name().local(), "AuthnRequest");
    assert!(received.is_signed());
    let trusted = certificate(&key);
    let other = certificate(&signing_key());
    assert!(received.verified(&[&other, &trusted]).is_ok());
    assert_eq!(
        received.verified(&[&other]).unwrap_err().kind(),
        SamlErrorKind::Signature
    );

    let reordered = {
        let (signed, signature) = query.split_once("&Signature=").unwrap();
        format!("Signature={signature}&{signed}")
    };
    let received = Received::from_redirect(&reordered, &Limits::default()).unwrap();
    assert!(received.verified(&[&trusted]).is_ok());

    let tampered = query.replace("RelayState=back", "RelayState=elsewhere");
    let received = Received::from_redirect(&tampered, &Limits::default()).unwrap();
    assert_eq!(
        received.verified(&[&trusted]).unwrap_err().kind(),
        SamlErrorKind::Signature
    );

    let unsigned =
        Received::from_redirect(&redirect(REQUEST, None, None), &Limits::default()).unwrap();
    assert!(!unsigned.is_signed());
    assert_eq!(unsigned.relay_state(), None);
    assert_eq!(
        unsigned.verified(&[&trusted]).unwrap_err().kind(),
        SamlErrorKind::Signature
    );
}

#[test]
fn malformed_redirect_queries_are_refused() {
    let message = deflated(REQUEST);
    let bomb = deflated(&" ".repeat(2 << 20));
    let doctype = deflated("<!DOCTYPE x [<!ENTITY a \"b\">]><x>&a;</x>");
    let cases = [
        (String::new(), SamlErrorKind::Malformed),
        (
            format!("SAMLRequest={message}&SAMLRequest={message}"),
            SamlErrorKind::Malformed,
        ),
        (
            format!("SAMLRequest={message}&SAMLResponse={message}"),
            SamlErrorKind::Malformed,
        ),
        (
            format!("SAMLRequest={message}&SigAlg={}", encoded(RSA_SHA256)),
            SamlErrorKind::Malformed,
        ),
        (
            format!(
                "SAMLRequest={message}&SigAlg={}&Signature=AAAA",
                encoded(RSA_SHA1)
            ),
            SamlErrorKind::Unsupported,
        ),
        (
            format!("SAMLRequest={}", encoded(&base64(REQUEST.as_bytes()))),
            SamlErrorKind::Malformed,
        ),
        (format!("SAMLRequest={bomb}"), SamlErrorKind::Malformed),
        (format!("SAMLRequest={doctype}"), SamlErrorKind::Malformed),
        ("SAMLRequest=%FF".to_owned(), SamlErrorKind::Malformed),
    ];
    for (query, kind) in cases {
        assert_eq!(
            refusal(Received::from_redirect(&query, &Limits::default())),
            kind,
            "{query}"
        );
    }
}

#[test]
fn post_messages_verify_by_their_enveloped_signature() {
    let key = signing_key();
    let trusted = certificate(&key);
    let request = parse(REQUEST.as_bytes(), &Limits::default()).unwrap();
    let signed = sign_enveloped(request.root(), &key, Some(&trusted), Placement::First).unwrap();
    let wrapped = base64(serialize(&signed).as_bytes())
        .as_bytes()
        .chunks(76)
        .map(|line| String::from_utf8_lossy(line).into_owned())
        .collect::<Vec<_>>()
        .join("\r\n");
    let received = Received::from_post(
        [("SAMLRequest", wrapped.as_str()), ("RelayState", "state 1")],
        &Limits::default(),
    )
    .unwrap();
    assert_eq!(received.binding(), SamlBinding::HttpPost);
    assert_eq!(received.relay_state(), Some("state 1"));
    assert!(received.is_signed());
    let verified = received
        .verified(&[&trusted as &dyn VerificationKey])
        .unwrap();
    assert_eq!(verified.attribute(None, "ID"), Some("_request"));
    assert_eq!(
        received
            .verified(&[&certificate(&signing_key())])
            .unwrap_err()
            .kind(),
        SamlErrorKind::Signature
    );

    let unsigned_message = base64(REQUEST.as_bytes());
    let unsigned = Received::from_post(
        [("SAMLResponse", unsigned_message.as_str())],
        &Limits::default(),
    )
    .unwrap();
    assert_eq!(unsigned.kind(), MessageKind::Response);
    assert!(!unsigned.is_signed());
    assert_eq!(
        unsigned.verified(&[&trusted]).unwrap_err().kind(),
        SamlErrorKind::Signature
    );
    assert_eq!(
        refusal(Received::from_post(
            [("RelayState", "state")],
            &Limits::default()
        )),
        SamlErrorKind::Malformed
    );
}
