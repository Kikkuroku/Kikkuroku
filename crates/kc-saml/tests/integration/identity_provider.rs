use kc_crypto::{KeyRing, SigningKey, base64, generate_key};
use kc_model::vocabulary::saml::{binding, name_id};
use kc_model::{
    KeyAlgorithm, KeyStatus, RealmContext, RealmId, RealmKey, RealmKeyId, TenantContext, TenantId,
    Timestamp,
};
use kc_saml::IdentityProvider;
use kc_saml::vocabulary::{METADATA_NAMESPACE, PROTOCOL_NAMESPACE};
use kc_xmlsec::vocabulary::DSIG_NAMESPACE;
use kc_xmlsec::{Document, Element, Limits, parse, serialize};

const ISSUER: &str = "https://auth.example/realms/main";
const ENDPOINT: &str = "https://auth.example/realms/main/protocol/saml";
const LOGOUT: &str = "https://auth.example/realms/main/protocol/saml/logout";

fn key(realm: RealmContext, algorithm: KeyAlgorithm, status: KeyStatus) -> RealmKey {
    generate_key(RealmKeyId::generate(), realm, algorithm, Timestamp::now())
        .unwrap()
        .with_status(status)
}

fn described(stored: &[RealmKey]) -> Document {
    let keys = KeyRing::load(stored).unwrap();
    let idp = IdentityProvider {
        entity_id: ISSUER,
        single_sign_on: ENDPOINT,
        single_logout: LOGOUT,
        keys: &keys,
    };
    parse(serialize(&idp.descriptor()).as_bytes(), &Limits::default()).unwrap()
}

/// The `IDPSSODescriptor` of `document`, its only role.
fn role(document: &Document) -> &Element {
    let entity = document.root();
    assert!(
        entity
            .name()
            .is(Some(METADATA_NAMESPACE), "EntityDescriptor")
    );
    assert_eq!(entity.attribute(None, "entityID"), Some(ISSUER));
    let [descriptor] = children(entity, "IDPSSODescriptor")[..] else {
        panic!("one IDPSSODescriptor");
    };
    descriptor
}

fn children<'a>(element: &'a Element, local: &str) -> Vec<&'a Element> {
    element
        .child_elements()
        .filter(|child| child.name().is(Some(METADATA_NAMESPACE), local))
        .collect()
}

fn signature_text(element: &Element, local: &str) -> String {
    element
        .descendants()
        .find(|child| child.name().is(Some(DSIG_NAMESPACE), local))
        .map(Element::text)
        .unwrap_or_default()
}

fn certificate(key: &RealmKey) -> String {
    base64(SigningKey::load(key).unwrap().certificate().unwrap().der())
}

#[test]
fn certified_keys_are_published_active_ones_first() {
    let realm = TenantContext::new(TenantId::generate()).realm(RealmId::generate());
    let passive = key(realm, KeyAlgorithm::Es256, KeyStatus::Passive);
    let active = key(realm, KeyAlgorithm::Rs256, KeyStatus::Active);
    let uncertified = RealmKey {
        certificate: None,
        ..key(realm, KeyAlgorithm::Rs512, KeyStatus::Active)
    };
    let document = described(&[
        passive.clone(),
        uncertified,
        key(realm, KeyAlgorithm::Hs512, KeyStatus::Active),
        key(realm, KeyAlgorithm::Ps256, KeyStatus::Disabled),
        active.clone(),
    ]);
    let published: Vec<(Option<&str>, String, String)> = children(role(&document), "KeyDescriptor")
        .into_iter()
        .map(|key| {
            (
                key.attribute(None, "use"),
                signature_text(key, "KeyName"),
                signature_text(key, "X509Certificate"),
            )
        })
        .collect();
    assert_eq!(
        published,
        [
            (Some("signing"), active.kid.clone(), certificate(&active)),
            (Some("signing"), passive.kid.clone(), certificate(&passive)),
        ]
    );
}

#[test]
fn the_role_follows_the_schema_order() {
    let realm = TenantContext::new(TenantId::generate()).realm(RealmId::generate());
    let document = described(&[key(realm, KeyAlgorithm::Rs256, KeyStatus::Active)]);
    let descriptor = role(&document);
    assert_eq!(
        descriptor.attribute(None, "protocolSupportEnumeration"),
        Some(PROTOCOL_NAMESPACE)
    );
    assert_eq!(descriptor.attribute(None, "WantAuthnRequestsSigned"), None);
    let order: Vec<&str> = descriptor
        .child_elements()
        .map(|child| child.name().local())
        .collect();
    assert_eq!(
        order,
        [
            "KeyDescriptor",
            "SingleLogoutService",
            "SingleLogoutService",
            "NameIDFormat",
            "NameIDFormat",
            "NameIDFormat",
            "NameIDFormat",
            "SingleSignOnService",
            "SingleSignOnService",
        ]
    );
}

#[test]
fn services_cover_both_bindings_and_every_name_id_format() {
    let realm = TenantContext::new(TenantId::generate()).realm(RealmId::generate());
    let document = described(&[key(realm, KeyAlgorithm::Rs256, KeyStatus::Active)]);
    let descriptor = role(&document);
    let services = |local| -> Vec<(Option<&str>, Option<&str>)> {
        children(descriptor, local)
            .into_iter()
            .map(|service| {
                (
                    service.attribute(None, "Binding"),
                    service.attribute(None, "Location"),
                )
            })
            .collect()
    };
    assert_eq!(
        services("SingleSignOnService"),
        [
            (Some(binding::HTTP_POST), Some(ENDPOINT)),
            (Some(binding::HTTP_REDIRECT), Some(ENDPOINT)),
        ]
    );
    assert_eq!(
        services("SingleLogoutService"),
        [
            (Some(binding::HTTP_POST), Some(LOGOUT)),
            (Some(binding::HTTP_REDIRECT), Some(LOGOUT)),
        ]
    );
    let formats: Vec<String> = children(descriptor, "NameIDFormat")
        .into_iter()
        .map(Element::text)
        .collect();
    assert_eq!(
        formats,
        [
            name_id::UNSPECIFIED,
            name_id::EMAIL_ADDRESS,
            name_id::PERSISTENT,
            name_id::TRANSIENT
        ]
    );
}
