use kc_crypto::base64;
use kc_model::{
    AcrValue, AuthnContextComparison, NameIdFormat, NameIdPolicy, RequestSigning,
    RequestedAuthnContext, ResponseBinding, SamlBinding, SamlEndpoints, SamlSettings,
    X509Certificate,
};
use kc_saml::{AuthnRequest, Received, SamlErrorKind};
use kc_xmlsec::Limits;
use url::Url;

use crate::common::{certificate, redirect, signing_key};

const ENDPOINT: &str = "https://idp.example/realms/main/protocol/saml";
const POST_ACS: &str = "https://sp.example/acs/post";
const REDIRECT_ACS: &str = "https://sp.example/acs/redirect";
const PROTOCOL: &str = "urn:oasis:names:tc:SAML:2.0:protocol";
const ASSERTION: &str = "urn:oasis:names:tc:SAML:2.0:assertion";
const REDIRECT_BINDING: &str = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect";

/// An authentication request with `attributes` on it and `content` in it after the issuer.
fn request(attributes: &str, content: &str) -> String {
    format!(
        "<samlp:AuthnRequest xmlns:samlp=\"{PROTOCOL}\" xmlns:saml=\"{ASSERTION}\" \
         ID=\"_request\" Version=\"2.0\" IssueInstant=\"2026-10-28T12:00:00Z\"{attributes}>\
         <saml:Issuer>https://sp.example/metadata</saml:Issuer>{content}</samlp:AuthnRequest>"
    )
}

fn posted(xml: &str) -> Received {
    let message = base64(xml.as_bytes());
    Received::from_post(
        [("SAMLRequest", message.as_str()), ("RelayState", "state")],
        &Limits::default(),
    )
    .unwrap()
}

fn settings() -> SamlSettings {
    SamlSettings {
        assertion_consumers: SamlEndpoints {
            post: Some(Url::parse(POST_ACS).unwrap()),
            redirect: Some(Url::parse(REDIRECT_ACS).unwrap()),
        },
        ..SamlSettings::new(Url::parse(POST_ACS).unwrap())
    }
}

fn validated(
    xml: &str,
    settings: &SamlSettings,
) -> Result<kc_model::SamlAuthnRequest, SamlErrorKind> {
    let received = posted(xml);
    AuthnRequest::read(&received)
        .and_then(|request| request.validate(&received, settings, ENDPOINT))
        .map_err(|err| err.kind())
}

#[test]
fn requests_are_read_with_everything_they_ask_for() {
    let xml = request(
        &format!(
            " Destination=\"{ENDPOINT}\" AssertionConsumerServiceURL=\"{REDIRECT_ACS}\" \
             ProtocolBinding=\"{REDIRECT_BINDING}\" ForceAuthn=\"true\" IsPassive=\"1\""
        ),
        "<saml:Subject><saml:NameID>alice@example.com</saml:NameID></saml:Subject>\
         <samlp:NameIDPolicy Format=\"urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress\" \
         AllowCreate=\"true\"/>\
         <samlp:RequestedAuthnContext Comparison=\"minimum\">\
         <saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:Password\
         </saml:AuthnContextClassRef><saml:AuthnContextClassRef>gold</saml:AuthnContextClassRef>\
         </samlp:RequestedAuthnContext>",
    );
    let received = posted(&xml);
    let request = AuthnRequest::read(&received).unwrap();
    assert_eq!(request.issuer, "https://sp.example/metadata");
    assert_eq!(request.protocol_binding, Some(SamlBinding::HttpRedirect));
    let context = RequestedAuthnContext {
        comparison: AuthnContextComparison::Minimum,
        class_refs: vec![
            AcrValue::parse("urn:oasis:names:tc:SAML:2.0:ac:classes:Password").unwrap(),
            AcrValue::parse("gold").unwrap(),
        ],
    };
    let settings = SamlSettings {
        binding: ResponseBinding::Requested,
        ..settings()
    };
    let login = request.validate(&received, &settings, ENDPOINT).unwrap();
    assert_eq!(login.id.as_deref(), Some("_request"));
    assert_eq!(login.consumer.as_str(), REDIRECT_ACS);
    assert_eq!(login.binding, SamlBinding::HttpRedirect);
    assert_eq!(login.relay_state.as_deref(), Some("state"));
    assert_eq!(login.name_id, NameIdFormat::EmailAddress);
    assert!(login.force_authn && login.is_passive);
    assert_eq!(login.login_hint.as_deref(), Some("alice@example.com"));
    assert_eq!(login.requested_context, Some(context));
}

#[test]
fn unreadable_requests_are_refused() {
    let cases = [
        (
            request("", "").replace("AuthnRequest", "LogoutRequest"),
            SamlErrorKind::Malformed,
        ),
        (
            request("", "").replace(" ID=\"_request\"", ""),
            SamlErrorKind::Malformed,
        ),
        (
            request("", "").replace("Version=\"2.0\"", "Version=\"1.1\""),
            SamlErrorKind::Malformed,
        ),
        (
            request("", "").replace("2026-10-28T12:00:00Z", "yesterday"),
            SamlErrorKind::Malformed,
        ),
        (
            request("", "").replace("https://sp.example/metadata", " "),
            SamlErrorKind::Malformed,
        ),
        (
            request(" AssertionConsumerServiceURL=\"acs\"", ""),
            SamlErrorKind::Malformed,
        ),
        (
            request(
                " ProtocolBinding=\"urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Artifact\"",
                "",
            ),
            SamlErrorKind::Unsupported,
        ),
        (
            request(
                "",
                "<samlp:RequestedAuthnContext><saml:AuthnContextDeclRef>decl\
                 </saml:AuthnContextDeclRef></samlp:RequestedAuthnContext>",
            ),
            SamlErrorKind::Unsupported,
        ),
        (
            request(
                "",
                "<samlp:RequestedAuthnContext Comparison=\"most\"><saml:AuthnContextClassRef>gold\
                 </saml:AuthnContextClassRef></samlp:RequestedAuthnContext>",
            ),
            SamlErrorKind::Malformed,
        ),
    ];
    for (xml, kind) in cases {
        assert_eq!(
            AuthnRequest::read(&posted(&xml))
                .map(drop)
                .map_err(|err| err.kind()),
            Err(kind),
            "{xml}"
        );
    }
    let response = base64(request("", "").as_bytes());
    let received =
        Received::from_post([("SAMLResponse", response.as_str())], &Limits::default()).unwrap();
    assert_eq!(
        AuthnRequest::read(&received).unwrap_err().kind(),
        SamlErrorKind::Malformed
    );
}

#[test]
fn consumers_and_bindings_follow_the_provider() {
    let plain = request("", "");
    let posted_by_default = validated(&plain, &settings()).unwrap();
    assert_eq!(
        (
            posted_by_default.consumer.as_str(),
            posted_by_default.binding
        ),
        (POST_ACS, SamlBinding::HttpPost)
    );
    let named = request(
        &format!(" AssertionConsumerServiceURL=\"{REDIRECT_ACS}\""),
        "",
    );
    let forced = validated(&named, &settings()).unwrap();
    assert_eq!(
        (forced.consumer.as_str(), forced.binding),
        (REDIRECT_ACS, SamlBinding::HttpPost)
    );
    let requested = SamlSettings {
        binding: ResponseBinding::Requested,
        ..settings()
    };
    let by_consumer = validated(&named, &requested).unwrap();
    assert_eq!(by_consumer.binding, SamlBinding::HttpRedirect);
    let by_binding = validated(
        &request(&format!(" ProtocolBinding=\"{REDIRECT_BINDING}\""), ""),
        &requested,
    )
    .unwrap();
    assert_eq!(
        (by_binding.consumer.as_str(), by_binding.binding),
        (REDIRECT_ACS, SamlBinding::HttpRedirect)
    );
    let only_post = SamlSettings {
        binding: ResponseBinding::Requested,
        ..SamlSettings::new(Url::parse(POST_ACS).unwrap())
    };
    let fallback = validated(
        &request(&format!(" ProtocolBinding=\"{REDIRECT_BINDING}\""), ""),
        &only_post,
    )
    .unwrap();
    assert_eq!(
        (fallback.consumer.as_str(), fallback.binding),
        (POST_ACS, SamlBinding::HttpPost)
    );
    let mismatched = request(
        &format!(
            " ProtocolBinding=\"{REDIRECT_BINDING}\" AssertionConsumerServiceURL=\"{POST_ACS}\""
        ),
        "",
    );
    assert_eq!(
        validated(&mismatched, &requested).map(drop),
        Err(SamlErrorKind::Malformed)
    );
    assert_eq!(
        validated(
            &request(
                " AssertionConsumerServiceURL=\"https://evil.example/acs\"",
                ""
            ),
            &settings()
        )
        .map(drop),
        Err(SamlErrorKind::Malformed)
    );
    assert_eq!(
        validated(
            &request(" Destination=\"https://idp.example/elsewhere\"", ""),
            &settings()
        )
        .map(drop),
        Err(SamlErrorKind::Malformed)
    );
}

#[test]
fn name_id_formats_follow_the_provider_policy() {
    let asking = |format: &str| {
        request(
            "",
            &format!("<samlp:NameIDPolicy Format=\"urn:oasis:names:tc:SAML:{format}\"/>"),
        )
    };
    let requested = SamlSettings {
        name_id: NameIdPolicy::Requested {
            default: NameIdFormat::Persistent,
        },
        ..settings()
    };
    let format =
        |xml: &str, settings: &SamlSettings| validated(xml, settings).map(|login| login.name_id);
    assert_eq!(
        format(&request("", ""), &requested),
        Ok(NameIdFormat::Persistent)
    );
    assert_eq!(
        format(&asking("1.1:nameid-format:unspecified"), &requested),
        Ok(NameIdFormat::Persistent)
    );
    assert_eq!(
        format(&asking("2.0:nameid-format:transient"), &requested),
        Ok(NameIdFormat::Transient)
    );
    assert_eq!(
        format(&asking("2.0:nameid-format:kerberos"), &requested),
        Err(SamlErrorKind::Unsupported)
    );
    let forced = SamlSettings {
        name_id: NameIdPolicy::Forced {
            format: NameIdFormat::EmailAddress,
        },
        ..settings()
    };
    assert_eq!(
        format(&asking("2.0:nameid-format:kerberos"), &forced),
        Ok(NameIdFormat::EmailAddress)
    );
}

#[test]
fn required_signatures_are_checked_with_the_provider_certificates() {
    let key = signing_key();
    let required = SamlSettings {
        requests: RequestSigning::Required {
            certificates: vec![X509Certificate::new(base64(certificate(&key).der()))],
        },
        ..settings()
    };
    let check = |xml: &str, signer: Option<&kc_crypto::SigningKey>| {
        let received =
            Received::from_redirect(&redirect(xml, None, signer), &Limits::default()).unwrap();
        AuthnRequest::read(&received)
            .and_then(|request| request.validate(&received, &required, ENDPOINT))
            .map(drop)
            .map_err(|err| err.kind())
    };
    let addressed = request(&format!(" Destination=\"{ENDPOINT}\""), "");
    assert_eq!(check(&addressed, Some(&key)), Ok(()));
    assert_eq!(check(&addressed, None), Err(SamlErrorKind::Signature));
    assert_eq!(
        check(&addressed, Some(&signing_key())),
        Err(SamlErrorKind::Signature)
    );
    assert_eq!(
        check(&request("", ""), Some(&key)),
        Err(SamlErrorKind::Malformed)
    );
    assert_eq!(validated(&addressed, &settings()).map(drop), Ok(()));
}

#[test]
fn unsolicited_logins_answer_the_provider_s_consumer() {
    assert_eq!(kc_saml::unsolicited(&settings(), None), None);
    let enabled = SamlSettings {
        idp_initiated: kc_model::IdpInitiatedSso::Enabled {
            name: "portal".parse().unwrap(),
            relay_state: Some("/home".to_owned()),
        },
        name_id: NameIdPolicy::Forced {
            format: NameIdFormat::EmailAddress,
        },
        ..settings()
    };
    let login = kc_saml::unsolicited(&enabled, None).unwrap();
    assert_eq!(login.id, None);
    assert_eq!(
        (login.consumer.as_str(), login.binding),
        (POST_ACS, SamlBinding::HttpPost)
    );
    assert_eq!(login.relay_state.as_deref(), Some("/home"));
    assert_eq!(login.name_id, NameIdFormat::EmailAddress);
    assert!(!login.force_authn && !login.is_passive);
    let asked = kc_saml::unsolicited(&enabled, Some("/asked".to_owned())).unwrap();
    assert_eq!(asked.relay_state.as_deref(), Some("/asked"));
    let redirect_only = SamlSettings {
        assertion_consumers: SamlEndpoints {
            post: None,
            redirect: Some(Url::parse(REDIRECT_ACS).unwrap()),
        },
        ..enabled
    };
    let login = kc_saml::unsolicited(&redirect_only, None).unwrap();
    assert_eq!(
        (login.consumer.as_str(), login.binding),
        (REDIRECT_ACS, SamlBinding::HttpRedirect)
    );
}
