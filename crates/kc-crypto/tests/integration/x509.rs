//! Certificates issued with `rcgen`: parsing, chain validation and `x5c` on JWKs.

use std::net::{IpAddr, Ipv4Addr};

use aws_lc_rs::digest::{SHA1_OUTPUT_LEN, SHA256, digest};
use chrono::{NaiveDate, NaiveTime};
use kc_crypto::x509::{
    BasicConstraints, Certificate, CertificateChain, CertificateThumbprint, DistinguishedName,
    KeyPurpose, SubjectAltName, TrustAnchors, X509ErrorKind,
};
use kc_crypto::{
    Jwk, JwkParams, JwsHeader, SigningKey, UnverifiedJws, base64url, from_base64url, sign,
};
use kc_model::{KeyAlgorithm, Timestamp};
use rcgen::{
    BasicConstraints as PathLength, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, SanType, SerialNumber, SignatureAlgorithm, date_time_ymd,
};
use serde_json::{Value, json};

const ROOT: &str = "Example Root CA";
const OTHER_ROOT: &str = "Other Root CA";
const INTERMEDIATE: &str = "Example Issuing CA";
const INTERMEDIATE_SUBJECT: &str = "CN=Example Issuing CA";
const SUB_INTERMEDIATE: &str = "Example Department CA";
const CLIENT: &str = "client.example.com";
const ORGANIZATION: &str = "Example, Inc.";
const UNIT: &str = "Payments";
const CLIENT_SUBJECT: &str = r"OU=Payments,O=Example\, Inc.,CN=client.example.com";
const CLIENT_SUBJECT_TYPED: &str = r" ou = Payments , o=Example\2C Inc., cn=client.example.com ";
const EMAIL: &str = "ops@example.com";
const EMAIL_ADDRESS_OID: [u64; 7] = [1, 2, 840, 113_549, 1, 9, 1];
const URI: &str = "spiffe://example.com/client";
const IP: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 10);
const SERIAL: [u8; 3] = [0x01, 0x42, 0x42];
const NO_INTERMEDIATES: u8 = 0;
const ZERO: u8 = 0;

/// Year, month and day; certificates are valid from `FROM` to `UNTIL`.
type Day = (i32, u8, u8);
const FROM: Day = (2030, 1, 1);
const UNTIL: Day = (2031, 1, 1);
const DURING: Day = (2030, 6, 1);
const BEFORE: Day = (2029, 6, 1);
const AFTER: Day = (2031, 6, 1);
/// An intermediate valid only until shortly after `FROM`.
const SHORTLY_AFTER_FROM: Day = (2030, 2, 1);

const KID: &str = "client-key";
const PAYLOAD: &[u8] = br#"{"sub":"client"}"#;
const X5C: &str = "x5c";
const EXPLANATORY_TEXT: &str = "subject=CN = client.example.com\n";
const NOT_A_CERTIFICATE: &[u8] = b"not a certificate";
const NOT_BASE64: &str = "not base64!";
const NOTHING: &str = "";

/// A key and the certificate issued for it, parsed and as `rcgen` wrote it in PEM.
struct Issued {
    params: CertificateParams,
    key: KeyPair,
    certificate: Certificate,
    pem: String,
}

impl Issued {
    fn self_signed(params: CertificateParams, key: KeyPair) -> Self {
        let issued = params.self_signed(&key).unwrap();
        Self::new(params, key, &issued)
    }

    /// A certificate for `params` and `key`, issued by this one.
    fn issue(&self, params: CertificateParams, key: KeyPair) -> Self {
        let issued = params
            .signed_by(&key, &Issuer::from_params(&self.params, &self.key))
            .unwrap();
        Self::new(params, key, &issued)
    }

    fn new(params: CertificateParams, key: KeyPair, issued: &rcgen::Certificate) -> Self {
        Self {
            params,
            key,
            certificate: Certificate::from_der(issued.der()).unwrap(),
            pem: issued.pem(),
        }
    }
}

/// A root, an intermediate it issued and a client certificate the intermediate issued.
struct Pki {
    root: Issued,
    intermediate: Issued,
    client: Issued,
}

impl Pki {
    fn new() -> Self {
        Self::with_client(client_params())
    }

    fn with_client(client: CertificateParams) -> Self {
        let root = Issued::self_signed(authority(ROOT), ec_key());
        let intermediate = root.issue(authority(INTERMEDIATE), ec_key());
        let client = intermediate.issue(client, ec_key());
        Self {
            root,
            intermediate,
            client,
        }
    }

    fn chain(&self) -> CertificateChain {
        CertificateChain::new(
            self.client.certificate.clone(),
            vec![self.intermediate.certificate.clone()],
        )
    }

    fn anchors(&self) -> TrustAnchors {
        TrustAnchors::new(vec![self.root.certificate.clone()]).unwrap()
    }
}

fn key(algorithm: &'static SignatureAlgorithm) -> KeyPair {
    KeyPair::generate_for(algorithm).unwrap()
}

fn ec_key() -> KeyPair {
    key(&rcgen::PKCS_ECDSA_P256_SHA256)
}

fn day((year, month, day): Day) -> Timestamp {
    NaiveDate::from_ymd_opt(year, month.into(), day.into())
        .unwrap()
        .and_time(NaiveTime::MIN)
        .and_utc()
}

fn params(common_name: &str, is_ca: IsCa) -> CertificateParams {
    let mut params = CertificateParams::default();
    params.distinguished_name = rcgen::DistinguishedName::new();
    params
        .distinguished_name
        .push(DnType::CommonName, common_name);
    params.is_ca = is_ca;
    params.not_before = date_time_ymd(FROM.0, FROM.1, FROM.2);
    params.not_after = date_time_ymd(UNTIL.0, UNTIL.1, UNTIL.2);
    params
}

fn authority(common_name: &str) -> CertificateParams {
    params(common_name, IsCa::Ca(PathLength::Unconstrained))
}

fn client_params() -> CertificateParams {
    let mut params = params(CLIENT, IsCa::ExplicitNoCa);
    params
        .distinguished_name
        .push(DnType::OrganizationName, ORGANIZATION);
    params
        .distinguished_name
        .push(DnType::OrganizationalUnitName, UNIT);
    params.subject_alt_names = vec![
        SanType::DnsName(CLIENT.try_into().unwrap()),
        SanType::URI(URI.try_into().unwrap()),
        SanType::Rfc822Name(EMAIL.try_into().unwrap()),
        SanType::IpAddress(IpAddr::V4(IP)),
    ];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    params.serial_number = Some(SerialNumber::from_slice(&SERIAL));
    params
}

fn rejection(
    anchors: &TrustAnchors,
    chain: &CertificateChain,
    at: Day,
    purpose: KeyPurpose,
) -> X509ErrorKind {
    anchors.verify(chain, day(at), purpose).unwrap_err().kind()
}

#[test]
fn certificates_expose_names_validity_constraints_and_serial() {
    let pki = Pki::new();
    let client = &pki.client.certificate;
    assert_eq!(client.subject().to_string(), CLIENT_SUBJECT);
    assert_eq!(client.subject().common_name(), Some(CLIENT));
    assert_eq!(
        CLIENT_SUBJECT.parse::<DistinguishedName>().unwrap(),
        *client.subject()
    );
    assert_eq!(
        CLIENT_SUBJECT_TYPED.parse::<DistinguishedName>().unwrap(),
        *client.subject()
    );
    assert_eq!(client.issuer(), pki.intermediate.certificate.subject());
    assert_eq!(client.issuer().to_string(), INTERMEDIATE_SUBJECT);
    assert_eq!(client.serial_number(), SERIAL);
    assert_eq!(client.validity().not_before(), day(FROM));
    assert_eq!(client.validity().not_after(), day(UNTIL));
    assert!(client.validity().contains(day(DURING)));
    assert!(!client.validity().contains(day(BEFORE)));
    assert!(!client.validity().contains(day(AFTER)));
    assert_eq!(client.basic_constraints(), BasicConstraints::EndEntity);
    assert_eq!(
        pki.root.certificate.basic_constraints(),
        BasicConstraints::Authority {
            max_path_length: None
        }
    );
    assert_eq!(
        client.alt_names(),
        [
            SubjectAltName::Dns(CLIENT.to_owned()),
            SubjectAltName::Uri(URI.to_owned()),
            SubjectAltName::Email(EMAIL.to_owned()),
            SubjectAltName::Ip(IpAddr::V4(IP)),
        ]
    );
}

#[test]
fn subject_email_addresses_are_read_from_the_name() {
    let mut params = params(CLIENT, IsCa::NoCa);
    params
        .distinguished_name
        .push(DnType::CustomDnType(EMAIL_ADDRESS_OID.to_vec()), EMAIL);
    let certificate = Issued::self_signed(params, ec_key()).certificate;
    assert_eq!(certificate.subject().email_address(), Some(EMAIL));
    assert_eq!(certificate.subject().common_name(), Some(CLIENT));
}

#[test]
fn thumbprints_are_the_sha256_of_the_der() {
    let certificate = Issued::self_signed(params(CLIENT, IsCa::NoCa), ec_key()).certificate;
    let expected = base64url(digest(&SHA256, certificate.der()).as_ref());
    assert_eq!(certificate.thumbprint().as_str(), expected);
    assert_eq!(
        expected.parse::<CertificateThumbprint>().unwrap(),
        *certificate.thumbprint()
    );
    for wrong in [CLIENT.to_owned(), base64url(&[ZERO; SHA1_OUTPUT_LEN])] {
        assert_eq!(
            wrong.parse::<CertificateThumbprint>().unwrap_err().kind(),
            X509ErrorKind::Malformed
        );
    }
}

#[test]
fn der_pem_and_base64_round_trip() {
    let pki = Pki::new();
    let client = &pki.client.certificate;
    assert_eq!(Certificate::from_pem(&client.to_pem()).unwrap(), *client);
    assert_eq!(Certificate::from_pem(&pki.client.pem).unwrap(), *client);
    assert_eq!(
        Certificate::from_base64(&client.to_base64()).unwrap(),
        *client
    );

    let bundle = [
        EXPLANATORY_TEXT,
        &client.to_pem(),
        EXPLANATORY_TEXT,
        &pki.intermediate.certificate.to_pem(),
    ]
    .concat();
    assert_eq!(CertificateChain::from_pem(&bundle).unwrap(), pki.chain());
    assert_eq!(
        Certificate::from_pem(&bundle).unwrap_err().kind(),
        X509ErrorKind::Malformed
    );
    let anchors = TrustAnchors::from_pem(&pki.root.certificate.to_pem()).unwrap();
    assert_eq!(
        anchors.certificates(),
        std::slice::from_ref(&pki.root.certificate)
    );
}

#[test]
fn malformed_certificates_are_rejected() {
    let certificate = Issued::self_signed(params(CLIENT, IsCa::NoCa), ec_key()).certificate;
    let der = certificate.der();
    let (_, truncated) = der.split_last().unwrap();
    let trailing = [der, NOT_A_CERTIFICATE].concat();
    for input in [&[][..], NOT_A_CERTIFICATE, truncated, &trailing] {
        assert_eq!(
            Certificate::from_der(input).unwrap_err().kind(),
            X509ErrorKind::Malformed
        );
    }
    let pem = certificate.to_pem();
    let (begin, _) = pem.split_once(char::is_whitespace).unwrap();
    for input in [NOTHING, begin, EXPLANATORY_TEXT] {
        assert!(Certificate::from_pem(input).is_err());
        assert!(CertificateChain::from_pem(input).is_err());
    }
    assert!(Certificate::from_base64(NOT_BASE64).is_err());
    assert!(CertificateChain::from_certificates(Vec::new()).is_err());
}

#[test]
fn certificate_keys_verify_signatures() {
    let algorithms: [(KeyAlgorithm, &'static SignatureAlgorithm); 5] = [
        (KeyAlgorithm::Es256, &rcgen::PKCS_ECDSA_P256_SHA256),
        (KeyAlgorithm::Es384, &rcgen::PKCS_ECDSA_P384_SHA384),
        (KeyAlgorithm::Es512, &rcgen::PKCS_ECDSA_P521_SHA512),
        (KeyAlgorithm::EdDsa, &rcgen::PKCS_ED25519),
        (KeyAlgorithm::Rs256, &rcgen::PKCS_RSA_SHA256),
    ];
    for (algorithm, rcgen_algorithm) in algorithms {
        let key = key(rcgen_algorithm);
        let signer = SigningKey::imported(KID, algorithm, &key.serialize_der()).unwrap();
        let certificate = Issued::self_signed(params(CLIENT, IsCa::NoCa), key).certificate;
        let token = sign(&JwsHeader::for_key(&signer), PAYLOAD, &signer).unwrap();
        assert_eq!(
            UnverifiedJws::parse(&token)
                .unwrap()
                .verify(&certificate)
                .unwrap(),
            PAYLOAD,
            "{algorithm:?}"
        );
        assert_eq!(
            certificate.public_jwk().unwrap().params,
            signer.public_jwk().unwrap().params,
            "{algorithm:?}"
        );
    }
}

#[test]
fn chains_lead_to_their_anchor() {
    let pki = Pki::new();
    let chain = pki.chain();
    let anchors = pki.anchors();
    let path = anchors
        .verify(&chain, day(DURING), KeyPurpose::ClientAuth)
        .unwrap();
    assert_eq!(path.leaf(), &pki.client.certificate);
    assert_eq!(path.intermediates(), [&pki.intermediate.certificate]);
    assert_eq!(path.anchor(), &pki.root.certificate);

    let closer = TrustAnchors::new(vec![
        pki.root.certificate.clone(),
        pki.intermediate.certificate.clone(),
    ])
    .unwrap();
    let lone = CertificateChain::from(pki.client.certificate.clone());
    let path = closer
        .verify(&lone, day(DURING), KeyPurpose::ClientAuth)
        .unwrap();
    assert_eq!(path.intermediates(), Vec::<&Certificate>::new());
    assert_eq!(path.anchor(), &pki.intermediate.certificate);
}

#[test]
fn chains_without_a_path_to_an_anchor_are_untrusted() {
    let pki = Pki::new();
    let lone = CertificateChain::from(pki.client.certificate.clone());
    let unrelated = TrustAnchors::new(vec![
        Issued::self_signed(authority(OTHER_ROOT), ec_key()).certificate,
    ])
    .unwrap();
    let nothing = TrustAnchors::new(Vec::new()).unwrap();
    for (anchors, chain) in [
        (&pki.anchors(), &lone),
        (&unrelated, &pki.chain()),
        (&nothing, &pki.chain()),
    ] {
        assert_eq!(
            rejection(anchors, chain, DURING, KeyPurpose::Any),
            X509ErrorKind::UntrustedIssuer
        );
    }
}

#[test]
fn every_certificate_on_the_path_must_be_valid_at_the_time() {
    let pki = Pki::new();
    let (anchors, chain) = (pki.anchors(), pki.chain());
    assert_eq!(
        rejection(&anchors, &chain, BEFORE, KeyPurpose::Any),
        X509ErrorKind::NotYetValid
    );
    assert_eq!(
        rejection(&anchors, &chain, AFTER, KeyPurpose::Any),
        X509ErrorKind::Expired
    );

    let mut short_lived = authority(INTERMEDIATE);
    short_lived.not_after = date_time_ymd(
        SHORTLY_AFTER_FROM.0,
        SHORTLY_AFTER_FROM.1,
        SHORTLY_AFTER_FROM.2,
    );
    let intermediate = pki.root.issue(short_lived, ec_key());
    let client = intermediate.issue(client_params(), ec_key());
    let chain = CertificateChain::new(client.certificate, vec![intermediate.certificate]);
    assert_eq!(
        rejection(&anchors, &chain, DURING, KeyPurpose::Any),
        X509ErrorKind::Expired
    );
}

#[test]
fn signatures_must_verify_with_the_issuers_key() {
    let pki = Pki::new();
    let impostor = Issued::self_signed(authority(ROOT), ec_key());
    let forged = impostor.issue(authority(INTERMEDIATE), ec_key());
    let client = forged.issue(client_params(), ec_key());
    let chain = CertificateChain::new(client.certificate, vec![forged.certificate]);
    assert_eq!(
        rejection(&pki.anchors(), &chain, DURING, KeyPurpose::Any),
        X509ErrorKind::InvalidSignature
    );
}

#[test]
fn issuers_must_be_authorities_within_their_path_length() {
    let constrained = || {
        let mut params = authority(INTERMEDIATE);
        params.is_ca = IsCa::Ca(PathLength::Constrained(NO_INTERMEDIATES));
        params
    };
    let pki = Pki::new();
    let intermediate = pki.root.issue(constrained(), ec_key());
    let sub_intermediate = intermediate.issue(authority(SUB_INTERMEDIATE), ec_key());
    let client = sub_intermediate.issue(client_params(), ec_key());
    let too_long = CertificateChain::new(
        client.certificate,
        vec![sub_intermediate.certificate, intermediate.certificate],
    );
    assert_eq!(
        rejection(&pki.anchors(), &too_long, DURING, KeyPurpose::Any),
        X509ErrorKind::ConstraintViolated
    );

    let root = Issued::self_signed(constrained(), ec_key());
    let intermediate = root.issue(authority(SUB_INTERMEDIATE), ec_key());
    let client = intermediate.issue(client_params(), ec_key());
    let anchors = TrustAnchors::new(vec![root.certificate]).unwrap();
    let below_constrained_anchor =
        CertificateChain::new(client.certificate.clone(), vec![intermediate.certificate]);
    assert_eq!(
        rejection(&anchors, &below_constrained_anchor, DURING, KeyPurpose::Any),
        X509ErrorKind::ConstraintViolated
    );

    let end_entity = pki
        .root
        .issue(params(INTERMEDIATE, IsCa::ExplicitNoCa), ec_key());
    let client = end_entity.issue(client_params(), ec_key());
    let chain = CertificateChain::new(client.certificate, vec![end_entity.certificate]);
    assert_eq!(
        rejection(&pki.anchors(), &chain, DURING, KeyPurpose::Any),
        X509ErrorKind::ConstraintViolated
    );

    let authority_as_leaf = CertificateChain::from(pki.intermediate.certificate.clone());
    assert_eq!(
        rejection(&pki.anchors(), &authority_as_leaf, DURING, KeyPurpose::Any),
        X509ErrorKind::ConstraintViolated
    );
}

#[test]
fn self_signed_certificates_are_trusted_by_thumbprint() {
    let pinned = Issued::self_signed(authority(CLIENT), ec_key()).certificate;
    let anchors = TrustAnchors::new(vec![pinned.clone()]).unwrap();
    let chain = CertificateChain::from(pinned.clone());
    let path = anchors
        .verify(&chain, day(DURING), KeyPurpose::ClientAuth)
        .unwrap();
    assert_eq!(path.anchor(), &pinned);
    assert_eq!(path.intermediates(), Vec::<&Certificate>::new());
    assert_eq!(
        rejection(&anchors, &chain, AFTER, KeyPurpose::ClientAuth),
        X509ErrorKind::Expired
    );

    let same_name = Issued::self_signed(params(CLIENT, IsCa::NoCa), ec_key()).certificate;
    assert_eq!(
        rejection(
            &anchors,
            &CertificateChain::from(same_name),
            DURING,
            KeyPurpose::ClientAuth
        ),
        X509ErrorKind::InvalidSignature
    );
}

#[test]
fn client_authentication_needs_a_client_purpose_when_one_is_listed() {
    let mut server_only = client_params();
    server_only.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let pki = Pki::with_client(server_only);
    let (anchors, chain) = (pki.anchors(), pki.chain());
    assert_eq!(
        rejection(&anchors, &chain, DURING, KeyPurpose::ClientAuth),
        X509ErrorKind::PurposeNotAllowed
    );
    assert!(anchors.verify(&chain, day(DURING), KeyPurpose::Any).is_ok());

    let mut unrestricted = client_params();
    unrestricted.extended_key_usages = Vec::new();
    let pki = Pki::with_client(unrestricted);
    assert!(
        pki.anchors()
            .verify(&pki.chain(), day(DURING), KeyPurpose::ClientAuth)
            .is_ok()
    );
}

#[test]
fn jwks_carry_their_certificate_chain_as_x5c() {
    let pki = Pki::new();
    let jwk = pki
        .client
        .certificate
        .public_jwk()
        .unwrap()
        .with_x5c(pki.chain())
        .unwrap();
    let json = serde_json::to_value(&jwk).unwrap();
    assert_eq!(
        json[X5C],
        json!([
            pki.client.certificate.to_base64(),
            pki.intermediate.certificate.to_base64()
        ])
    );
    assert_eq!(serde_json::from_value::<Jwk>(json).unwrap(), jwk);
}

#[test]
fn x5c_must_hold_the_key_of_its_jwk() {
    let pki = Pki::new();
    let other = pki.intermediate.certificate.public_jwk().unwrap();
    assert_eq!(
        other.clone().with_x5c(pki.chain()).unwrap_err().kind(),
        X509ErrorKind::KeyMismatch
    );
    let with_x5c = |x5c: Value| {
        let Value::Object(members) = serde_json::to_value(&other).unwrap() else {
            panic!("a JWK is a JSON object")
        };
        Value::Object(members.into_iter().chain([(X5C.to_owned(), x5c)]).collect())
    };
    for x5c in [
        json!([pki.client.certificate.to_base64()]),
        json!([NOT_BASE64]),
        json!([]),
    ] {
        assert!(serde_json::from_value::<Jwk>(with_x5c(x5c)).is_err());
    }
    assert!(
        serde_json::from_value::<Jwk>(with_x5c(json!([pki.intermediate.certificate.to_base64()])))
            .is_ok()
    );
}

#[test]
fn rsa_jwks_match_their_certificate_despite_leading_zeros() {
    let certificate =
        Issued::self_signed(params(CLIENT, IsCa::NoCa), key(&rcgen::PKCS_RSA_SHA256)).certificate;
    let jwk = certificate.public_jwk().unwrap();
    let JwkParams::Rsa { n, e } = jwk.params.clone() else {
        panic!("an RSA certificate has an RSA key")
    };
    let padded = Jwk {
        params: JwkParams::Rsa {
            n: base64url(&[&[ZERO][..], &from_base64url(&n).unwrap()].concat()),
            e,
        },
        ..jwk
    };
    assert!(padded.with_x5c(CertificateChain::from(certificate)).is_ok());
}
