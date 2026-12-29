use kc_crypto::{DecryptionKey, KeyRing, SigningKey, base64, generate_key};
use kc_model::{
    AssertionCipher, AssertionEncryption, EncryptionAlgorithm, KeyAlgorithm, NameIdFormat,
    NameIdPolicy, RealmId, RealmKeyAlgorithm, RealmKeyId, RequestSigning, SamlEndpoints,
    SignedParts, TenantContext, TenantId, Timestamp, X509Certificate,
};
use kc_saml::{RealmServiceProvider, SamlErrorKind, ServiceProvider};
use kc_xmlsec::{Limits, parse, serialize};
use url::Url;

const MD: &str = "urn:oasis:names:tc:SAML:2.0:metadata";
const DS: &str = "http://www.w3.org/2000/09/xmldsig#";
const SAML2: &str = "urn:oasis:names:tc:SAML:2.0:protocol";
const POST: &str = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST";
const REDIRECT: &str = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect";
const ARTIFACT: &str = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Artifact";
const SOAP: &str = "urn:oasis:names:tc:SAML:2.0:bindings:SOAP";

fn certificate(algorithm: KeyAlgorithm) -> String {
    let realm = TenantContext::new(TenantId::generate()).realm(RealmId::generate());
    let key = generate_key(RealmKeyId::generate(), realm, algorithm, Timestamp::now()).unwrap();
    base64(SigningKey::load(&key).unwrap().certificate().unwrap().der())
}

/// `encoded` wrapped in lines of 64 characters, as metadata often carries certificates.
fn wrapped(encoded: &str) -> String {
    encoded
        .as_bytes()
        .chunks(64)
        .map(|line| String::from_utf8_lossy(line).into_owned())
        .collect::<Vec<_>>()
        .join("\n")
}

fn key(usage: Option<&str>, certificate: &str, methods: &[&str]) -> String {
    let usage = usage
        .map(|usage| format!(" use=\"{usage}\""))
        .unwrap_or_default();
    let methods = methods
        .iter()
        .map(|method| format!("<md:EncryptionMethod Algorithm=\"{method}\"/>"))
        .collect::<Vec<_>>()
        .concat();
    format!(
        "<md:KeyDescriptor{usage}><ds:KeyInfo xmlns:ds=\"{DS}\"><ds:X509Data>\
         <ds:X509Certificate>{certificate}</ds:X509Certificate>\
         </ds:X509Data></ds:KeyInfo>{methods}</md:KeyDescriptor>"
    )
}

fn entity(role_attributes: &str, role: &str) -> String {
    format!(
        "<md:EntityDescriptor xmlns:md=\"{MD}\" entityID=\"https://sp.example/metadata\">\
         <md:SPSSODescriptor protocolSupportEnumeration=\"{SAML2}\"{role_attributes}>{role}\
         </md:SPSSODescriptor></md:EntityDescriptor>"
    )
}

fn consumer(binding: &str, location: &str, extra: &str) -> String {
    format!("<md:AssertionConsumerService Binding=\"{binding}\" Location=\"{location}\"{extra}/>")
}

fn read(xml: &str) -> Result<ServiceProvider, SamlErrorKind> {
    let document = parse(xml.as_bytes(), &Limits::default()).unwrap();
    ServiceProvider::from_metadata(&document).map_err(|err| err.kind())
}

fn url(text: &str) -> Url {
    Url::parse(text).unwrap()
}

#[test]
fn metadata_gives_the_provider_settings() {
    let signing = certificate(KeyAlgorithm::Es256);
    let encrypting = certificate(KeyAlgorithm::Rs256);
    let role = [
        key(Some("signing"), &wrapped(&signing), &[]),
        key(
            Some("encryption"),
            &encrypting,
            &[
                "http://www.w3.org/2001/04/xmlenc#aes128-cbc",
                "http://www.w3.org/2009/xmlenc11#aes128-gcm",
            ],
        ),
        format!(
            "<md:SingleLogoutService Binding=\"{SOAP}\" Location=\"https://sp.example/soap\"/>"
        ),
        format!(
            "<md:SingleLogoutService Binding=\"{REDIRECT}\" Location=\"https://sp.example/slo\"/>"
        ),
        "<md:NameIDFormat>urn:oasis:names:tc:SAML:2.0:nameid-format:kerberos</md:NameIDFormat>"
            .to_owned(),
        "<md:NameIDFormat> urn:oasis:names:tc:SAML:2.0:nameid-format:persistent </md:NameIDFormat>"
            .to_owned(),
        consumer(
            ARTIFACT,
            "https://sp.example/artifact",
            " index=\"0\" isDefault=\"true\"",
        ),
        consumer(POST, "https://sp.example/acs/1", " index=\"1\""),
        consumer(
            POST,
            "https://sp.example/acs/2",
            " index=\"2\" isDefault=\"true\"",
        ),
        consumer(
            REDIRECT,
            "https://sp.example/acs/3",
            " index=\"3\" isDefault=\"false\"",
        ),
    ]
    .concat();
    let xml = format!(
        "<md:EntitiesDescriptor xmlns:md=\"{MD}\">{}</md:EntitiesDescriptor>",
        entity(
            " AuthnRequestsSigned=\"true\" WantAssertionsSigned=\"1\"",
            &role
        )
        .replace(&format!(" xmlns:md=\"{MD}\""), "")
    );
    let provider = read(&xml).unwrap();
    assert_eq!(provider.entity_id.as_str(), "https://sp.example/metadata");
    let settings = provider.settings;
    assert_eq!(
        settings.assertion_consumers,
        SamlEndpoints {
            post: Some(url("https://sp.example/acs/2")),
            redirect: Some(url("https://sp.example/acs/3")),
        }
    );
    assert_eq!(
        settings.logout,
        SamlEndpoints {
            post: None,
            redirect: Some(url("https://sp.example/slo")),
        }
    );
    assert_eq!(
        settings.name_id,
        NameIdPolicy::Requested {
            default: NameIdFormat::Persistent
        }
    );
    assert_eq!(settings.signed, SignedParts::ResponseAndAssertions);
    assert_eq!(
        settings.requests,
        RequestSigning::Required {
            certificates: vec![X509Certificate::new(signing)]
        }
    );
    assert_eq!(
        settings.encryption,
        AssertionEncryption::Enabled {
            certificate: X509Certificate::new(encrypting),
            method: AssertionCipher::Aes128Gcm,
        }
    );
}

#[test]
fn unsaid_settings_keep_their_defaults() {
    let shared = certificate(KeyAlgorithm::Rs256);
    let provider = read(&entity(
        "",
        &[
            key(None, &shared, &[]),
            consumer(POST, "https://sp.example/acs", ""),
        ]
        .concat(),
    ))
    .unwrap();
    let settings = provider.settings;
    assert_eq!(settings.name_id, NameIdPolicy::default());
    assert_eq!(settings.signed, SignedParts::Response);
    assert_eq!(settings.requests, RequestSigning::Optional);
    assert_eq!(settings.encryption, AssertionEncryption::Disabled);
    assert_eq!(settings.logout, SamlEndpoints::default());
    let signed = read(&entity(
        " AuthnRequestsSigned=\"true\"",
        &[
            key(None, &shared, &[]),
            consumer(POST, "https://sp.example/acs", ""),
        ]
        .concat(),
    ))
    .unwrap();
    assert_eq!(
        signed.settings.requests,
        RequestSigning::Required {
            certificates: vec![X509Certificate::new(shared)]
        }
    );
}

#[test]
fn metadata_the_realm_cannot_serve_is_refused() {
    let acs = consumer(POST, "https://sp.example/acs", "");
    let rsa = certificate(KeyAlgorithm::Rs256);
    let idp = format!(
        "<md:EntityDescriptor xmlns:md=\"{MD}\" entityID=\"https://idp.example\">\
         <md:IDPSSODescriptor protocolSupportEnumeration=\"{SAML2}\"/></md:EntityDescriptor>"
    );
    let cases = [
        ("<other/>".to_owned(), SamlErrorKind::Malformed),
        (
            format!(
                "<md:EntitiesDescriptor xmlns:md=\"{MD}\">{0}{0}</md:EntitiesDescriptor>",
                entity("", &acs).replace(&format!(" xmlns:md=\"{MD}\""), "")
            ),
            SamlErrorKind::Malformed,
        ),
        (
            entity("", &acs).replace(" entityID=\"https://sp.example/metadata\"", ""),
            SamlErrorKind::Malformed,
        ),
        (idp, SamlErrorKind::Malformed),
        (
            entity("", &acs).replace(SAML2, "urn:oasis:names:tc:SAML:1.1:protocol"),
            SamlErrorKind::Malformed,
        ),
        (
            entity("", &consumer(ARTIFACT, "https://sp.example/acs", "")),
            SamlErrorKind::Unsupported,
        ),
        (
            entity("", &consumer(POST, "not a url", "")),
            SamlErrorKind::Malformed,
        ),
        (
            entity(" AuthnRequestsSigned=\"true\"", &acs),
            SamlErrorKind::Malformed,
        ),
        (
            entity(
                " AuthnRequestsSigned=\"true\"",
                &[key(Some("encryption"), &rsa, &[]), acs.clone()].concat(),
            ),
            SamlErrorKind::Malformed,
        ),
        (
            entity("", &[key(Some("both"), &rsa, &[]), acs.clone()].concat()),
            SamlErrorKind::Malformed,
        ),
        (
            entity("", &[key(None, "bm90IGEgY2VydGlmaWNhdGU=", &[]), acs.clone()].concat()),
            SamlErrorKind::Malformed,
        ),
        (
            entity(
                "",
                &[
                    format!(
                        "<md:KeyDescriptor><ds:KeyInfo xmlns:ds=\"{DS}\"><ds:KeyName>sp</ds:KeyName>\
                         </ds:KeyInfo></md:KeyDescriptor>"
                    ),
                    acs.clone(),
                ]
                .concat(),
            ),
            SamlErrorKind::Unsupported,
        ),
        (
            entity(
                "",
                &[
                    key(Some("encryption"), &certificate(KeyAlgorithm::Es256), &[]),
                    acs.clone(),
                ]
                .concat(),
            ),
            SamlErrorKind::Unsupported,
        ),
    ];
    for (xml, kind) in cases {
        assert_eq!(read(&xml).map(|_| ()), Err(kind), "{xml}");
    }
}

#[test]
fn the_realms_service_provider_metadata_imports_as_a_provider() {
    let realm = TenantContext::new(TenantId::generate()).realm(RealmId::generate());
    let stored = [
        KeyAlgorithm::Rs256.into(),
        EncryptionAlgorithm::RsaOaep.into(),
    ]
    .map(|algorithm: RealmKeyAlgorithm| {
        generate_key(RealmKeyId::generate(), realm, algorithm, Timestamp::now()).unwrap()
    });
    let keys = KeyRing::load(&stored).unwrap();
    let endpoint = "https://auth.example/realms/main/broker/corp/endpoint";
    let described = |signs_requests, wants_signed_assertions, name_id, encryption| {
        let sp = RealmServiceProvider {
            entity_id: "https://auth.example/realms/main",
            endpoint,
            keys: &keys,
            signs_requests,
            wants_signed_assertions,
            name_id,
            encryption,
        };
        read(&serialize(&sp.descriptor())).unwrap()
    };

    let strict = described(
        true,
        true,
        Some(NameIdFormat::Persistent),
        keys.encrypted_for(),
    );
    assert_eq!(
        strict.entity_id.as_str(),
        "https://auth.example/realms/main"
    );
    let settings = strict.settings;
    assert_eq!(
        settings.assertion_consumers,
        SamlEndpoints {
            post: Some(url(endpoint)),
            redirect: None,
        }
    );
    assert_eq!(
        settings.logout,
        SamlEndpoints {
            post: Some(url(endpoint)),
            redirect: Some(url(endpoint)),
        }
    );
    assert_eq!(
        settings.name_id,
        NameIdPolicy::Requested {
            default: NameIdFormat::Persistent
        }
    );
    assert_eq!(settings.signed, SignedParts::ResponseAndAssertions);
    let certificate = keys
        .signer(KeyAlgorithm::Rs256)
        .and_then(|key| key.certificate())
        .map(|certificate| X509Certificate::new(base64(certificate.der())))
        .unwrap();
    assert_eq!(
        settings.requests,
        RequestSigning::Required {
            certificates: vec![certificate]
        }
    );

    let encrypted_for = keys
        .encrypted_for()
        .and_then(DecryptionKey::certificate)
        .map(|certificate| X509Certificate::new(base64(certificate.der())))
        .unwrap();
    assert_eq!(
        settings.encryption,
        AssertionEncryption::Enabled {
            certificate: encrypted_for,
            method: AssertionCipher::Aes128Gcm,
        }
    );

    let lenient = described(false, false, None, None).settings;
    assert_eq!(lenient.requests, RequestSigning::Optional);
    assert_eq!(lenient.signed, SignedParts::default());
    assert_eq!(lenient.encryption, AssertionEncryption::Disabled);
}
