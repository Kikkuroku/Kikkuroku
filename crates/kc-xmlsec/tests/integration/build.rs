use chrono::Utc;
use kc_crypto::{SigningKey, base64, generate_key};
use kc_model::{KeyAlgorithm, RealmId, RealmKeyId, TenantContext, TenantId};
use kc_xmlsec::vocabulary::DSIG_NAMESPACE;
use kc_xmlsec::{ElementBuilder, Limits, key_info, parse, serialize};

const MD: &str = "urn:oasis:names:tc:SAML:2.0:metadata";
const OTHER: &str = "urn:example:other";

#[test]
fn built_elements_serialize_to_what_parses_back() {
    let built = ElementBuilder::new(MD, "md", "EntityDescriptor")
        .with_attribute("entityID", "replaced")
        .with_attribute("entityID", "https://idp.example/?a=1&b=\"2\"")
        .with_child(ElementBuilder::new(MD, "md", "Organization").with_text("<Acme & Co>"))
        .with_child(
            ElementBuilder::new(DSIG_NAMESPACE, "ds", "KeyInfo")
                .with_child(ElementBuilder::new(OTHER, "md", "Rebound")),
        )
        .build();
    let xml = serialize(&built);
    assert_eq!(
        xml,
        "<md:EntityDescriptor xmlns:md=\"urn:oasis:names:tc:SAML:2.0:metadata\" \
         entityID=\"https://idp.example/?a=1&amp;b=&quot;2&quot;\">\
         <md:Organization>&lt;Acme &amp; Co&gt;</md:Organization>\
         <ds:KeyInfo xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\">\
         <md:Rebound xmlns:md=\"urn:example:other\"></md:Rebound>\
         </ds:KeyInfo>\
         </md:EntityDescriptor>"
    );
    let parsed = parse(xml.as_bytes(), &Limits::default()).unwrap();
    assert_eq!(parsed.root(), &built);
}

#[test]
fn key_info_names_the_key_and_carries_its_certificate() {
    let realm = TenantContext::new(TenantId::generate()).realm(RealmId::generate());
    let key = generate_key(
        RealmKeyId::generate(),
        realm,
        KeyAlgorithm::Rs256,
        Utc::now(),
    )
    .unwrap();
    let certificate = SigningKey::load(&key)
        .unwrap()
        .certificate()
        .unwrap()
        .clone();
    let ds = "xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\"";
    let encoded = base64(certificate.der());
    assert_eq!(
        serialize(&key_info(Some(&key.kid), &certificate).build()),
        format!(
            "<ds:KeyInfo {ds}><ds:KeyName>{}</ds:KeyName><ds:X509Data>\
             <ds:X509Certificate>{encoded}</ds:X509Certificate></ds:X509Data></ds:KeyInfo>",
            key.kid
        )
    );
    assert_eq!(
        serialize(&key_info(None, &certificate).build()),
        format!(
            "<ds:KeyInfo {ds}><ds:X509Data>\
             <ds:X509Certificate>{encoded}</ds:X509Certificate></ds:X509Data></ds:KeyInfo>"
        )
    );
}

#[test]
fn inserted_elements_keep_their_bindings() {
    let signed_elsewhere = parse(
        format!("<md:Inner xmlns:md=\"{OTHER}\" xmlns:x=\"urn:x\"><x:Leaf>v</x:Leaf></md:Inner>")
            .as_bytes(),
        &Limits::default(),
    )
    .unwrap();
    let built = ElementBuilder::new(MD, "md", "Outer")
        .with_attribute_if("present", Some("yes"))
        .with_attribute_if("absent", None::<&str>)
        .with_element(signed_elsewhere.root().clone())
        .build();
    let xml = serialize(&built);
    assert_eq!(
        xml,
        "<md:Outer xmlns:md=\"urn:oasis:names:tc:SAML:2.0:metadata\" present=\"yes\">\
         <md:Inner xmlns:md=\"urn:example:other\"><x:Leaf xmlns:x=\"urn:x\">v</x:Leaf></md:Inner>\
         </md:Outer>"
    );
    let inner = built.child_elements().next().unwrap();
    assert_eq!(inner.namespace_of("md"), Some(OTHER));
    let reparsed = parse(xml.as_bytes(), &Limits::default()).unwrap();
    assert_eq!(serialize(reparsed.root()), xml);
}
