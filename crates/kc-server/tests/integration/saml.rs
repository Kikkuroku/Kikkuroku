use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::http::header::{CONTENT_TYPE, COOKIE, LOCATION, SET_COOKIE};
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use kc_core::{default_keys, provision_tenant};
use kc_crypto::{KeyRing, PasswordHashing, VerificationKey, base64};
use kc_media::MediaType;
use kc_model::{
    AttributeNameFormat, AttributeValues, Client, ClientId, Credential, CredentialData,
    CredentialId, IdpInitiatedSso, KeyAlgorithm, MapperContainer, Mapping, ProtocolMapper, Realm,
    RealmId, SamlAttribute, SamlAttributeMapping, SamlEndpoints, SamlSettings, SamlValue,
    SignedParts, Tenant, TenantId, Timestamp, TokenTarget, User, UserField, UserId,
};
use kc_saml::{LogoutRequest, Received, persistent_name_id};
use kc_server::config::{CacheConfig, StorageConfig};
use kc_server::{AppState, ServerConfig, app, open_store};
use kc_storage::Store;
use kc_xmlsec::{Element, Limits};
use miniz_oxide::deflate::compress_to_vec;
use tower::ServiceExt;
use url::Url;

use crate::common::complete_profile;

/// Fetch metadata: what the browser loads the answer into.
const SEC_FETCH_DEST: &str = "sec-fetch-dest";
const ENDPOINT: &str = "/t/acme/realms/main/protocol/saml";
const DISCOVERY: &str = "/t/acme/realms/main/.well-known/openid-configuration";
const ENTITY: &str = "https://sp.example/metadata";
const ACS: &str = "https://sp.example/acs";
const SLO: &str = "https://sp.example/slo";
const LOGOUT: &str = "/t/acme/realms/main/protocol/openid-connect/logout";
const CONFIRM: &str = "/t/acme/realms/main/login-actions/logout";
const ORIGIN: &str = "http://localhost:8080";
const PASSWORD: &str = "correct horse battery staple";
const PROTOCOL: &str = "urn:oasis:names:tc:SAML:2.0:protocol";
const ASSERTION: &str = "urn:oasis:names:tc:SAML:2.0:assertion";
const DEFLATE_LEVEL: u8 = 6;
const ESCAPED_SLASH: &str = "&#x2f;";
const ESCAPED_AMPERSAND: &str = "&amp;";

struct Setup {
    app: Router,
    keys: KeyRing,
    realm: Realm,
    user: User,
}

async fn setup() -> Setup {
    let store: Arc<dyn Store> = open_store(&StorageConfig::Memory, Some(CacheConfig::default()))
        .await
        .unwrap();
    let now = Timestamp::now();
    let tenant = Tenant::new(TenantId::generate(), "acme".parse().unwrap(), now);
    let realm_id = RealmId::generate();
    let keys = default_keys(tenant.context().realm(realm_id), now)
        .await
        .unwrap();
    let ring = KeyRing::load(&keys).unwrap();
    let (tenant, realm) = provision_tenant(
        store.as_ref(),
        tenant,
        realm_id,
        "main".parse().unwrap(),
        keys,
    )
    .await
    .unwrap();
    let tx = store.begin(tenant.context()).await.unwrap();
    let mail = ProtocolMapper::new(
        Mapping::SamlAttribute(SamlAttributeMapping {
            value: SamlValue::User {
                field: UserField::Email,
            },
            attribute: SamlAttribute {
                name: "mail".to_owned(),
                friendly_name: None,
                name_format: AttributeNameFormat::Basic,
                values: AttributeValues::OneAttribute,
            },
        }),
        [TokenTarget::SamlAssertion],
    );
    let provider = realm.defaults.client_scopes.iter().fold(
        Client::new(
            ClientId::generate(),
            realm.context(),
            ENTITY.parse().unwrap(),
        )
        .with_saml(SamlSettings {
            signed: SignedParts::ResponseAndAssertions,
            idp_initiated: IdpInitiatedSso::Enabled {
                name: "portal".parse().unwrap(),
                relay_state: Some("/home".to_owned()),
            },
            logout: SamlEndpoints {
                post: None,
                redirect: Some(Url::parse(SLO).unwrap()),
            },
            ..SamlSettings::new(Url::parse(ACS).unwrap())
        })
        .with_mapper("mail".parse().unwrap(), mail),
        |client, (id, binding)| client.with_scope(*id, *binding),
    );
    tx.clients().create(provider).await.unwrap();
    let user = tx
        .users()
        .create(complete_profile(User::new(
            UserId::generate(),
            realm.context(),
            "jane".parse().unwrap(),
            now,
        )))
        .await
        .unwrap();
    tx.credentials()
        .create(Credential::new(
            CredentialId::generate(),
            realm.context(),
            user.id,
            CredentialData::Password(PasswordHashing::default().hash(PASSWORD).unwrap()),
            now,
        ))
        .await
        .unwrap();
    tx.commit().await.unwrap();
    Setup {
        app: app(AppState::new(store, ServerConfig::default())),
        keys: ring,
        realm,
        user,
    }
}

struct Answer {
    status: StatusCode,
    cookies: Vec<String>,
    location: Option<String>,
    body: String,
}

async fn send(app: &Router, request: Request<Body>) -> Answer {
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let cookies = response
        .headers()
        .get_all(SET_COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .filter_map(|value| value.split(';').next())
        .map(str::to_owned)
        .collect();
    let location = response
        .headers()
        .get(LOCATION)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    Answer {
        status,
        cookies,
        location,
        body: String::from_utf8_lossy(&bytes).into_owned(),
    }
}

fn encoded(pairs: &[(&str, &str)]) -> String {
    url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(pairs)
        .finish()
}

/// An authentication request `id` with `attributes` on it.
fn request(id: &str, attributes: &str) -> String {
    format!(
        "<samlp:AuthnRequest xmlns:samlp=\"{PROTOCOL}\" xmlns:saml=\"{ASSERTION}\" ID=\"{id}\" \
         Version=\"2.0\" IssueInstant=\"2026-10-28T12:00:00Z\"{attributes}>\
         <saml:Issuer>{ENTITY}</saml:Issuer></samlp:AuthnRequest>"
    )
}

/// `xml` over the HTTP-Redirect binding with the relay state `state`.
async fn redirected(app: &Router, xml: &str, cookies: &[String]) -> Answer {
    let message = base64(&compress_to_vec(xml.as_bytes(), DEFLATE_LEVEL));
    let query = encoded(&[("SAMLRequest", &message), ("RelayState", "state")]);
    send(
        app,
        Request::get(format!("{ENDPOINT}?{query}"))
            .header(COOKIE, cookies.join("; "))
            .body(Body::empty())
            .unwrap(),
    )
    .await
}

/// The value of the attribute `name` after `marker` in `html`, unescaped.
fn attribute_after(html: &str, marker: &str) -> String {
    html.split(marker)
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .unwrap_or_else(|| panic!("{marker} in {html}"))
        .replace(ESCAPED_SLASH, "/")
        .replace(ESCAPED_AMPERSAND, "&")
}

/// Signs in on the login page `page` as jane.
async fn signed_in(app: &Router, page: &Answer) -> Answer {
    let action = Url::parse(&attribute_after(&page.body, "action=\"")).unwrap();
    let token = attribute_after(&page.body, "name=\"form_token\" value=\"");
    send(
        app,
        Request::post(action.path())
            .header(CONTENT_TYPE, MediaType::FormUrlEncoded.as_str())
            .header("origin", "null")
            .header("sec-fetch-site", "same-origin")
            .header(COOKIE, page.cookies.join("; "))
            .body(Body::from(encoded(&[
                ("username", "jane"),
                ("password", PASSWORD),
                ("form_token", &token),
            ])))
            .unwrap(),
    )
    .await
}

/// The response the page `answer` posts to the provider, verified with the realm's key.
fn posted(answer: &Answer, keys: &KeyRing) -> (Received, Option<String>) {
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    assert_eq!(attribute_after(&answer.body, "action=\""), ACS);
    let response = attribute_after(&answer.body, "name=\"SAMLResponse\" value=\"");
    let relay_state = answer
        .body
        .contains("name=\"RelayState\"")
        .then(|| attribute_after(&answer.body, "name=\"RelayState\" value=\""));
    let received =
        Received::from_post([("SAMLResponse", response.as_str())], &Limits::default()).unwrap();
    let certificate = keys
        .signer(KeyAlgorithm::Rs256)
        .and_then(|key| key.certificate())
        .unwrap()
        .clone();
    assert!(
        received
            .verified(&[&certificate as &dyn VerificationKey])
            .is_ok()
    );
    (received, relay_state)
}

fn child<'a>(element: &'a Element, namespace: &str, local: &str) -> &'a Element {
    element
        .child_elements()
        .find(|child| child.name().is(Some(namespace), local))
        .unwrap_or_else(|| panic!("{local} in {}", element.name().local()))
}

fn status(response: &Element) -> Vec<String> {
    let code = child(child(response, PROTOCOL, "Status"), PROTOCOL, "StatusCode");
    std::iter::successors(Some(code), |code| {
        code.child_elements()
            .find(|child| child.name().is(Some(PROTOCOL), "StatusCode"))
    })
    .filter_map(|code| code.attribute(None, "Value"))
    .map(|value| value.rsplit(':').next().unwrap_or(value).to_owned())
    .collect()
}

#[tokio::test]
async fn providers_sign_users_in_and_reuse_their_session() {
    let setup = setup().await;
    let app = &setup.app;
    let page = redirected(app, &request("_first", ""), &[]).await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.body);
    assert!(page.body.contains("form_token"));
    let answer = signed_in(app, &page).await;
    let (received, relay_state) = posted(&answer, &setup.keys);
    assert_eq!(relay_state.as_deref(), Some("state"));
    let response = received.document().root();
    assert_eq!(response.attribute(None, "InResponseTo"), Some("_first"));
    assert_eq!(response.attribute(None, "Destination"), Some(ACS));
    assert_eq!(status(response), ["Success"]);
    let discovery = send(app, Request::get(DISCOVERY).body(Body::empty()).unwrap()).await;
    let issuer: serde_json::Value = serde_json::from_str(&discovery.body).unwrap();
    assert_eq!(
        child(response, ASSERTION, "Issuer").text(),
        issuer["issuer"].as_str().unwrap()
    );
    let assertion = child(response, ASSERTION, "Assertion");
    assert_eq!(
        child(child(assertion, ASSERTION, "Subject"), ASSERTION, "NameID").text(),
        "jane"
    );
    let audience = child(
        child(
            child(assertion, ASSERTION, "Conditions"),
            ASSERTION,
            "AudienceRestriction",
        ),
        ASSERTION,
        "Audience",
    );
    assert_eq!(audience.text(), ENTITY);
    let attribute = child(
        child(assertion, ASSERTION, "AttributeStatement"),
        ASSERTION,
        "Attribute",
    );
    assert_eq!(attribute.attribute(None, "Name"), Some("mail"));
    assert_eq!(
        child(attribute, ASSERTION, "AttributeValue").text(),
        "jane@example.com"
    );

    let jar: Vec<String> = page
        .cookies
        .iter()
        .chain(&answer.cookies)
        .cloned()
        .collect();
    let again = redirected(app, &request("_second", ""), &jar).await;
    let (received, _) = posted(&again, &setup.keys);
    assert_eq!(
        received.document().root().attribute(None, "InResponseTo"),
        Some("_second")
    );
    let forced = redirected(app, &request("_forced", " ForceAuthn=\"true\""), &jar).await;
    assert!(forced.body.contains("form_token"), "{}", forced.body);
}

#[tokio::test]
async fn posted_requests_get_persistent_name_ids() {
    let setup = setup().await;
    let xml = request("_posted", "").replace(
        "</saml:Issuer>",
        "</saml:Issuer><samlp:NameIDPolicy \
         Format=\"urn:oasis:names:tc:SAML:2.0:nameid-format:persistent\"/>",
    );
    let page = send(
        &setup.app,
        Request::post(ENDPOINT)
            .header(CONTENT_TYPE, MediaType::FormUrlEncoded.as_str())
            .body(Body::from(encoded(&[(
                "SAMLRequest",
                &base64(xml.as_bytes()),
            )])))
            .unwrap(),
    )
    .await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.body);
    let (received, relay_state) = posted(&signed_in(&setup.app, &page).await, &setup.keys);
    assert_eq!(relay_state, None);
    let name_id = child(
        child(
            child(received.document().root(), ASSERTION, "Assertion"),
            ASSERTION,
            "Subject",
        ),
        ASSERTION,
        "NameID",
    );
    let secret = setup.realm.identifier_secret.as_ref().unwrap();
    assert_eq!(
        name_id.text(),
        persistent_name_id(secret, &ENTITY.parse().unwrap(), &setup.user)
    );
}

#[tokio::test]
async fn providers_take_logins_they_did_not_ask_for_when_enabled() {
    let setup = setup().await;
    let page = send(
        &setup.app,
        Request::get(format!("{ENDPOINT}/clients/portal"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.body);
    let answer = signed_in(&setup.app, &page).await;
    let (received, relay_state) = posted(&answer, &setup.keys);
    assert_eq!(relay_state.as_deref(), Some("/home"));
    let response = received.document().root();
    assert_eq!(response.attribute(None, "InResponseTo"), None);
    assert_eq!(status(response), ["Success"]);
    let confirmation = child(
        child(
            child(response, ASSERTION, "Assertion"),
            ASSERTION,
            "Subject",
        ),
        ASSERTION,
        "SubjectConfirmation",
    );
    assert_eq!(
        child(confirmation, ASSERTION, "SubjectConfirmationData").attribute(None, "InResponseTo"),
        None
    );

    let jar: Vec<String> = page
        .cookies
        .iter()
        .chain(&answer.cookies)
        .cloned()
        .collect();
    let asked = send(
        &setup.app,
        Request::get(format!("{ENDPOINT}/clients/portal?RelayState=%2Fasked"))
            .header(COOKIE, jar.join("; "))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(posted(&asked, &setup.keys).1.as_deref(), Some("/asked"));
    let unknown = send(
        &setup.app,
        Request::get(format!("{ENDPOINT}/clients/elsewhere"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert!(!unknown.body.contains("SAMLResponse"));
}

#[tokio::test]
async fn logouts_tell_saml_providers_through_the_browser() {
    let setup = setup().await;
    let app = &setup.app;
    let page = redirected(app, &request("_login", ""), &[]).await;
    let answer = signed_in(app, &page).await;
    let (received, _) = posted(&answer, &setup.keys);
    let session_index = child(
        child(received.document().root(), ASSERTION, "Assertion"),
        ASSERTION,
        "AuthnStatement",
    )
    .attribute(None, "SessionIndex")
    .unwrap()
    .to_owned();
    let jar = page
        .cookies
        .iter()
        .chain(&answer.cookies)
        .cloned()
        .collect::<Vec<_>>()
        .join("; ");

    let asked = send(
        app,
        Request::get(LOGOUT)
            .header(COOKIE, &jar)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(asked.status, StatusCode::OK, "{}", asked.body);
    let confirmation = attribute_after(&asked.body, "name=\"confirmation\" value=\"");
    let logged_out = send(
        app,
        Request::post(CONFIRM)
            .header(CONTENT_TYPE, MediaType::FormUrlEncoded.as_str())
            .header("origin", ORIGIN)
            .header(COOKIE, &jar)
            .body(Body::from(encoded(&[("confirmation", &confirmation)])))
            .unwrap(),
    )
    .await;
    assert_eq!(logged_out.status, StatusCode::OK, "{}", logged_out.body);
    let notice = Url::parse(&attribute_after(&logged_out.body, "<iframe src=\"")).unwrap();
    assert!(notice.as_str().starts_with(SLO));
    let received = Received::from_redirect(notice.query().unwrap(), &Limits::default()).unwrap();
    let certificate = setup
        .keys
        .signer(KeyAlgorithm::Rs256)
        .and_then(|key| key.certificate())
        .unwrap()
        .clone();
    assert!(
        received
            .verified(&[&certificate as &dyn VerificationKey])
            .is_ok()
    );
    let request = LogoutRequest::read(&received).unwrap();
    assert_eq!(request.name_id, "jane");
    assert_eq!(request.session_indexes, [session_index]);
    assert_eq!(request.destination.as_deref(), Some(SLO));
}

/// A logout request of the provider for `name_id`'s session `index`, over HTTP-Redirect.
async fn logout_requested(app: &Router, name_id: &str, index: &str, cookies: &str) -> Answer {
    logout_loaded(app, name_id, index, cookies, None).await
}

/// [`logout_requested`] as the browser loads it into `dest` (`Sec-Fetch-Dest`), when given.
async fn logout_loaded(
    app: &Router,
    name_id: &str,
    index: &str,
    cookies: &str,
    dest: Option<&str>,
) -> Answer {
    let xml = format!(
        "<samlp:LogoutRequest xmlns:samlp=\"{PROTOCOL}\" xmlns:saml=\"{ASSERTION}\" \
         ID=\"_logout\" Version=\"2.0\" IssueInstant=\"2026-10-28T12:00:00Z\">\
         <saml:Issuer>{ENTITY}</saml:Issuer><saml:NameID>{name_id}</saml:NameID>\
         <samlp:SessionIndex>{index}</samlp:SessionIndex></samlp:LogoutRequest>"
    );
    let message = base64(&compress_to_vec(xml.as_bytes(), DEFLATE_LEVEL));
    let query = encoded(&[("SAMLRequest", &message), ("RelayState", "back")]);
    let request = Request::get(format!("{ENDPOINT}?{query}")).header(COOKIE, cookies);
    let request = match dest {
        Some(dest) => request.header(SEC_FETCH_DEST, dest),
        None => request,
    };
    send(app, request.body(Body::empty()).unwrap()).await
}

#[tokio::test]
async fn providers_log_their_users_out() {
    let setup = setup().await;
    let app = &setup.app;
    let page = redirected(app, &request("_login", ""), &[]).await;
    let answer = signed_in(app, &page).await;
    let (received, _) = posted(&answer, &setup.keys);
    let index = child(
        child(received.document().root(), ASSERTION, "Assertion"),
        ASSERTION,
        "AuthnStatement",
    )
    .attribute(None, "SessionIndex")
    .unwrap()
    .to_owned();
    let jar: Vec<String> = page
        .cookies
        .iter()
        .chain(&answer.cookies)
        .cloned()
        .collect();

    let foreign = logout_requested(app, "bob", &index, &jar.join("; ")).await;
    assert!(foreign.location.is_some(), "{}", foreign.body);
    let still = redirected(app, &request("_still", ""), &jar).await;
    assert!(still.body.contains("SAMLResponse"), "{}", still.body);

    let asked = logout_requested(app, "jane", &index, &jar.join("; ")).await;
    assert_eq!(asked.status, StatusCode::OK, "{:?}", asked.location);
    assert!(!clears_identity(&asked), "{:?}", asked.cookies);
    let confirmation = attribute_after(&asked.body, "name=\"confirmation\" value=\"");
    let unasked = redirected(app, &request("_unasked", ""), &jar).await;
    assert!(unasked.body.contains("SAMLResponse"), "{}", unasked.body);

    let logged_out = send(
        app,
        Request::post(CONFIRM)
            .header(CONTENT_TYPE, MediaType::FormUrlEncoded.as_str())
            .header("origin", ORIGIN)
            .header(COOKIE, jar.join("; "))
            .body(Body::from(encoded(&[("confirmation", &confirmation)])))
            .unwrap(),
    )
    .await;
    let location = Url::parse(logged_out.location.as_deref().unwrap()).unwrap();
    assert!(location.as_str().starts_with(SLO));
    assert!(
        logged_out
            .cookies
            .iter()
            .any(|cookie| cookie.starts_with("KC_IDENTITY=") && cookie.ends_with('='))
    );
    let response = Received::from_redirect(location.query().unwrap(), &Limits::default()).unwrap();
    assert_eq!(response.relay_state(), Some("back"));
    let certificate = setup
        .keys
        .signer(KeyAlgorithm::Rs256)
        .and_then(|key| key.certificate())
        .unwrap()
        .clone();
    let root = response
        .verified(&[&certificate as &dyn VerificationKey])
        .unwrap();
    assert!(root.name().is(Some(PROTOCOL), "LogoutResponse"));
    assert_eq!(root.attribute(None, "InResponseTo"), Some("_logout"));
    assert_eq!(status(root), ["Success"]);
    let again = redirected(app, &request("_again", ""), &jar).await;
    assert!(again.body.contains("form_token"), "{}", again.body);

    let acknowledged = send(
        app,
        Request::get(format!("{ENDPOINT}?{}", location.query().unwrap()))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(acknowledged.status, StatusCode::OK, "{}", acknowledged.body);
}

/// Whether `answer` clears the identity cookie.
fn clears_identity(answer: &Answer) -> bool {
    answer
        .cookies
        .iter()
        .any(|cookie| cookie.starts_with("KC_IDENTITY=") && cookie.ends_with('='))
}

#[tokio::test]
async fn unsigned_or_stray_logout_messages_leave_other_sessions_alone() {
    let setup = setup().await;
    let app = &setup.app;
    let page = redirected(app, &request("_login", ""), &[]).await;
    let answer = signed_in(app, &page).await;
    let (received, _) = posted(&answer, &setup.keys);
    let index = child(
        child(received.document().root(), ASSERTION, "Assertion"),
        ASSERTION,
        "AuthnStatement",
    )
    .attribute(None, "SessionIndex")
    .unwrap()
    .to_owned();
    let jar: Vec<String> = page
        .cookies
        .iter()
        .chain(&answer.cookies)
        .cloned()
        .collect();
    let alive = |id: &'static str| {
        let jar = jar.clone();
        async move {
            redirected(app, &request(id, ""), &jar)
                .await
                .body
                .contains("SAMLResponse")
        }
    };

    let embedded = logout_loaded(app, "jane", &index, &jar.join("; "), Some("image")).await;
    assert!(!clears_identity(&embedded), "{:?}", embedded.cookies);
    assert!(
        alive("_after_embedded").await,
        "a logout request loaded into a page ends nothing"
    );

    let elsewhere = logout_requested(app, "jane", &index, "").await;
    assert!(elsewhere.location.is_some(), "{}", elsewhere.body);
    assert!(
        alive("_after_unsigned").await,
        "an unsigned request names no session but the browser's own"
    );
    let foreign = logout_requested(app, "bob", &index, &jar.join("; ")).await;
    assert!(!clears_identity(&foreign), "{:?}", foreign.cookies);

    let xml = format!(
        "<samlp:LogoutResponse xmlns:samlp=\"{PROTOCOL}\" ID=\"_stray\" Version=\"2.0\" \
         IssueInstant=\"2026-10-28T12:00:00Z\"><samlp:Status><samlp:StatusCode \
         Value=\"urn:oasis:names:tc:SAML:2.0:status:Success\"/></samlp:Status>\
         </samlp:LogoutResponse>"
    );
    let message = base64(&compress_to_vec(xml.as_bytes(), DEFLATE_LEVEL));
    let stray = send(
        app,
        Request::get(format!(
            "{ENDPOINT}?{}",
            encoded(&[("SAMLResponse", &message)])
        ))
        .header(COOKIE, jar.join("; "))
        .body(Body::empty())
        .unwrap(),
    )
    .await;
    assert_eq!(stray.status, StatusCode::OK, "{}", stray.body);
    assert!(!clears_identity(&stray), "{:?}", stray.cookies);
    assert!(alive("_after_stray").await);
}

#[tokio::test]
async fn passive_requests_without_a_session_fail_at_the_provider() {
    let setup = setup().await;
    let answer = redirected(&setup.app, &request("_passive", " IsPassive=\"true\""), &[]).await;
    let (received, _) = posted(&answer, &setup.keys);
    let response = received.document().root();
    assert_eq!(status(response), ["Responder", "NoPassive"]);
    assert!(
        response
            .child_elements()
            .all(|child| !child.name().is(Some(ASSERTION), "Assertion"))
    );
}

#[tokio::test]
async fn requests_of_unknown_providers_are_refused() {
    let setup = setup().await;
    let unknown = redirected(
        &setup.app,
        &request("_unknown", "").replace(ENTITY, "https://unknown.example"),
        &[],
    )
    .await;
    assert!(!unknown.body.contains("SAMLResponse"));
    assert_ne!(unknown.status, StatusCode::OK);
    let garbled = send(
        &setup.app,
        Request::get(format!("{ENDPOINT}?SAMLRequest=garbled"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_ne!(garbled.status, StatusCode::OK);
}
