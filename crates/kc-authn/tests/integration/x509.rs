use crate::common::{Fixture, configured, step};
use kc_authn::vocabulary::field;
use kc_authn::{FlowResult, Form, Page, Run};
use kc_crypto::x509::Certificate;
use kc_model::Requirement::Alternative;
use kc_model::vocabulary::authenticator::{self as auth, config, x509_lookup, x509_mapping};
use kc_model::{Attributes, User};
use rcgen::{CertificateParams, DnType, KeyPair};

const JANE: &str = "jane";
const NOBODY: &str = "nobody";
const BADGE: &str = "badge";
const BADGE_NUMBER: &str = "B-1042";
const IGNORE: &str = "ignore";
const NO: &str = "false";

/// A self-signed certificate whose subject's common name is `name`.
fn certificate(name: &str) -> Certificate {
    let mut params = CertificateParams::default();
    params.distinguished_name = rcgen::DistinguishedName::new();
    params.distinguished_name.push(DnType::CommonName, name);
    let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    Certificate::from_der(params.self_signed(&key).unwrap().der()).unwrap()
}

/// A browser flow that tries the certificate first, configured with `entries`, then the
/// username and password.
async fn certificate_flow(entries: &[(&str, &str)], presented: Option<&str>) -> Fixture {
    let f = Fixture::new(|realm| realm).await.with_flow(vec![
        configured(auth::X509_USERNAME, Alternative, entries),
        step(auth::USERNAME_PASSWORD_FORM, Alternative),
    ]);
    Fixture {
        certificate: presented.map(certificate),
        ..f
    }
}

fn by_common_name() -> [(&'static str, &'static str); 1] {
    [(config::MAPPING_SOURCE, x509_mapping::SUBJECT_COMMON_NAME)]
}

fn answer(choice: &str) -> Form {
    Form::new([(field::CERTIFICATE.to_owned(), choice.to_owned())])
}

fn authenticated(run: &Run) -> Option<&User> {
    match &run.result {
        FlowResult::Authenticated(user) => Some(user),
        _ => None,
    }
}

fn shows_login(run: &Run) -> bool {
    matches!(run.result, FlowResult::Challenge(Page::Login { .. }))
}

#[tokio::test]
async fn certificates_sign_users_in_after_they_confirm() {
    let f = certificate_flow(&by_common_name(), Some(JANE)).await;
    let user = f.user(false).await;
    let start = f.run(f.session(&[]), None, None).await;
    let FlowResult::Challenge(Page::ConfirmCertificate { subject, username }) = &start.result
    else {
        panic!("a confirmation was expected, got {:?}", start.result)
    };
    assert_eq!(username, JANE);
    assert!(subject.contains(JANE));
    let confirmed = f
        .run(
            start.session.clone(),
            Some(answer(field::CERTIFICATE_CONTINUE)),
            None,
        )
        .await;
    assert_eq!(
        authenticated(&confirmed).map(|signed| signed.id),
        Some(user.id)
    );

    let ignored = f.run(start.session, Some(answer(IGNORE)), None).await;
    assert!(shows_login(&ignored));
}

#[tokio::test]
async fn without_a_certificate_naming_someone_the_flow_goes_on() {
    for presented in [None, Some(NOBODY)] {
        let f = certificate_flow(&by_common_name(), presented).await;
        f.user(false).await;
        let start = f.run(f.session(&[]), None, None).await;
        assert!(shows_login(&start), "{presented:?}");
    }
}

#[tokio::test]
async fn certificates_find_users_by_attribute_without_confirmation() {
    let entries = [
        (config::MAPPING_SOURCE, x509_mapping::SUBJECT_COMMON_NAME),
        (config::USER_LOOKUP, x509_lookup::ATTRIBUTE),
        (config::USER_ATTRIBUTE, BADGE),
        (config::CONFIRM, NO),
    ];
    let f = certificate_flow(&entries, Some(BADGE_NUMBER)).await;
    let user = f.user(false).await;
    let badged = f
        .save(User {
            attributes: Attributes::from([(BADGE.parse().unwrap(), vec![BADGE_NUMBER.to_owned()])]),
            ..user
        })
        .await;
    let start = f.run(f.session(&[]), None, None).await;
    assert_eq!(
        authenticated(&start).map(|signed| signed.id),
        Some(badged.id)
    );
}
