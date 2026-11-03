use axum::http::{Method, StatusCode};
use chrono::Utc;
use kc_crypto::{SigningKey, base64, generate_key};
use kc_media::MediaType;
use kc_model::vocabulary::management;
use kc_model::{KeyAlgorithm, RealmId, RealmKeyId, TenantContext, TenantId};
use serde_json::json;

use crate::common::{Harness, REALM, Response, TENANT, admin_path};

const ENTITY: &str = "https://sp.example/metadata";

fn certificate() -> String {
    let realm = TenantContext::new(TenantId::generate()).realm(RealmId::generate());
    let key = generate_key(
        RealmKeyId::generate(),
        realm,
        KeyAlgorithm::Rs256,
        Utc::now(),
    )
    .unwrap();
    base64(SigningKey::load(&key).unwrap().certificate().unwrap().der())
}

fn metadata(certificate: &str, consumer_binding: &str) -> String {
    format!(
        "<md:EntityDescriptor xmlns:md=\"urn:oasis:names:tc:SAML:2.0:metadata\" entityID=\"{ENTITY}\">\
         <md:SPSSODescriptor AuthnRequestsSigned=\"true\" \
         protocolSupportEnumeration=\"urn:oasis:names:tc:SAML:2.0:protocol\">\
         <md:KeyDescriptor use=\"signing\"><ds:KeyInfo xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\">\
         <ds:X509Data><ds:X509Certificate>{certificate}</ds:X509Certificate></ds:X509Data>\
         </ds:KeyInfo></md:KeyDescriptor>\
         <md:AssertionConsumerService Binding=\"urn:oasis:names:tc:SAML:2.0:bindings:{consumer_binding}\" \
         Location=\"https://sp.example/acs\" index=\"0\"/>\
         </md:SPSSODescriptor></md:EntityDescriptor>"
    )
}

async fn describe(harness: &Harness, token: &str, media_type: &str, body: &str) -> Response {
    harness
        .exchange_as(
            Method::POST,
            &admin_path("/clients/saml-metadata"),
            Some(token),
            Some((media_type, body.as_bytes().to_vec())),
            &[],
        )
        .await
}

#[tokio::test]
async fn service_provider_metadata_describes_a_client_to_create() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    let certificate = certificate();
    let described = describe(
        &harness,
        &admin,
        MediaType::SamlMetadata.as_str(),
        &metadata(&certificate, "HTTP-POST"),
    )
    .await;
    assert_eq!(described.status, StatusCode::OK, "{}", described.body);
    let client = &described.body;
    assert_eq!(client["clientId"], ENTITY);
    assert_eq!(client.get("id"), None);
    assert_eq!(client.get("oidc"), None);
    assert_eq!(client.get("clientScopes"), None);
    assert_eq!(
        client["saml"]["assertionConsumers"],
        json!({"post": "https://sp.example/acs"})
    );
    assert_eq!(
        client["saml"]["requests"],
        json!({"requirement": "required", "certificates": [certificate]})
    );
    let listed = harness
        .get(&admin_path("/clients?clientId=sp.example"), &admin)
        .await;
    assert_eq!(listed.body["items"], json!([]), "{}", listed.body);

    let created = harness
        .post(&admin_path("/clients"), &admin, client.clone())
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    assert_eq!(created.body["saml"], client["saml"]);
    assert!(
        created.body["clientScopes"]
            .as_object()
            .is_some_and(|scopes| !scopes.is_empty())
    );
}

#[tokio::test]
async fn only_metadata_the_realm_can_serve_is_described() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    let certificate = certificate();
    let as_xml = describe(
        &harness,
        &admin,
        "text/xml; charset=utf-8",
        &metadata(&certificate, "HTTP-Redirect"),
    )
    .await;
    assert_eq!(as_xml.status, StatusCode::OK, "{}", as_xml.body);

    let artifact_only = describe(
        &harness,
        &admin,
        MediaType::SamlMetadata.as_str(),
        &metadata(&certificate, "HTTP-Artifact"),
    )
    .await;
    assert_eq!(artifact_only.status, StatusCode::BAD_REQUEST);
    let entity = describe(
        &harness,
        &admin,
        MediaType::SamlMetadata.as_str(),
        "<!DOCTYPE x><x/>",
    )
    .await;
    assert_eq!(entity.status, StatusCode::BAD_REQUEST);
    let json = describe(&harness, &admin, MediaType::Json.as_str(), "{}").await;
    assert_eq!(json.status, StatusCode::UNSUPPORTED_MEDIA_TYPE);

    let viewer = harness
        .token(TENANT, REALM, &[management::role::VIEW_CLIENTS])
        .await;
    let forbidden = describe(
        &harness,
        &viewer,
        MediaType::SamlMetadata.as_str(),
        &metadata(&certificate, "HTTP-POST"),
    )
    .await;
    assert_eq!(forbidden.status, StatusCode::FORBIDDEN);
}
