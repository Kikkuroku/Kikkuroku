use chrono::Utc;
use kc_model::{
    ClientIdentifier, Email, NameIdFormat, RealmId, Secret, TenantContext, TenantId, User, UserId,
    Username,
};
use kc_saml::{NameId, SamlErrorKind, Subject, persistent_name_id};

const SHA256_BASE64URL_LEN: usize = 43;

fn user(name: &str) -> User {
    let realm = TenantContext::new(TenantId::generate()).realm(RealmId::generate());
    User::new(
        UserId::generate(),
        realm,
        Username::parse(name).unwrap(),
        Utc::now(),
    )
}

fn provider(entity: &str) -> ClientIdentifier {
    ClientIdentifier::parse(entity).unwrap()
}

#[test]
fn every_format_names_the_user() {
    let alice = user("alice").with_email(Email::parse("alice@example.com").unwrap(), true);
    let secret = Secret::new("identifier-secret");
    let sp = provider("https://sp.example/metadata");
    let subject = Subject {
        user: &alice,
        provider: &sp,
        identifier_secret: Some(&secret),
        transient: "transient-value",
    };
    let value = |format| subject.name_id(format).map(|NameId { value, .. }| value);
    assert_eq!(value(NameIdFormat::Unspecified), Ok("alice".to_owned()));
    assert_eq!(
        value(NameIdFormat::EmailAddress),
        Ok("alice@example.com".to_owned())
    );
    assert_eq!(
        value(NameIdFormat::Transient),
        Ok("transient-value".to_owned())
    );
    assert_eq!(
        value(NameIdFormat::Persistent),
        Ok(persistent_name_id(&secret, &sp, &alice))
    );
    assert_eq!(
        subject.name_id(NameIdFormat::Persistent).unwrap().format,
        NameIdFormat::Persistent
    );

    let bob = user("bob");
    let unnamed = Subject {
        user: &bob,
        identifier_secret: None,
        ..subject
    };
    for format in [NameIdFormat::EmailAddress, NameIdFormat::Persistent] {
        assert_eq!(
            unnamed.name_id(format).unwrap_err().kind(),
            SamlErrorKind::Unsupported,
            "{format:?}"
        );
    }
}

#[test]
fn persistent_name_ids_are_pairwise_and_stable() {
    let alice = user("alice");
    let secret = Secret::new("identifier-secret");
    let sp = provider("https://sp.example/metadata");
    let id = persistent_name_id(&secret, &sp, &alice);
    assert_eq!(id.len(), SHA256_BASE64URL_LEN);
    assert_eq!(persistent_name_id(&secret, &sp, &alice), id);
    for other in [
        persistent_name_id(&secret, &provider("https://other.example"), &alice),
        persistent_name_id(&secret, &sp, &user("alice")),
        persistent_name_id(&Secret::new("other-secret"), &sp, &alice),
    ] {
        assert_ne!(other, id);
    }
    assert!(!id.contains(&alice.id.to_string()));
}
