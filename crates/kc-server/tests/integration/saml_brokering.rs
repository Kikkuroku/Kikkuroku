use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::http::header::{CONTENT_TYPE, COOKIE, LOCATION, SET_COOKIE};
use axum::http::{Request, StatusCode};
use chrono::{SecondsFormat, Utc};
use http_body_util::BodyExt;
use kc_core::{RealmBlueprint, create_realm, default_keys, provision_tenant};
use kc_crypto::{DecryptionKey, KeyRing, PasswordHashing, base64, s256_challenge};
use kc_media::MediaType;
use kc_model::{
    AssertionCipher, AssertionEncryption, AttributeName, AttributeNameFormat, AttributeValues,
    Client, ClientId, Credential, CredentialData, CredentialId, GrantType, IdentityProvider,
    IdentityProviderId, IdentityProviderMapper, IdentityProviderMapperId, IdpClaimToAttribute,
    IdpMapping, KeyAlgorithm, MapperContainer, Mapping, OidcSettings, ProtocolMapper,
    ProviderSignatures, Realm, RealmId, RequestSigning, SamlAttribute, SamlAttributeMapping,
    SamlBinding, SamlEndpoints, SamlPrincipal, SamlProviderConfig, SamlService, SamlSettings,
    SamlValue, SignedRequests, Tenant, TenantId, TokenTarget, User, UserField, UserId,
    X509Certificate,
};
use kc_oidc::vocabulary::{param, pkce, response_type};
use kc_saml::{Received, SamlMessage, ServiceProvider};
use kc_server::config::{BrokeringConfig, CacheConfig, StorageConfig};
use kc_server::{AppState, OidcServices, ServerConfig, app, open_store};
use kc_storage::{Store, TenantTransaction};
use kc_xmlsec::{Limits, parse};
use miniz_oxide::deflate::compress_to_vec;
use tower::ServiceExt;
use url::Url;

use crate::common::complete_profile;

const ORIGIN: &str = "http://localhost:8080";
/// The realm signing in through the provider, and the realm acting as the provider.
const MAIN: &str = "/t/acme/realms/main";
const IDP: &str = "/t/acme/realms/idp";
const SAML: &str = "/protocol/saml";
const ALIAS: &str = "upstream";
const REDIRECT_URI: &str = "https://app.example/cb";
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const PASSWORD: &str = "correct horse battery staple";
const ESCAPED_SLASH: &str = "&#x2f;";
const ESCAPED_AMPERSAND: &str = "&amp;";
const SAML_RESPONSE: &str = "SAMLResponse";
const RELAY_STATE: &str = "RelayState";
const REPOSTED: &str = "kc_reposted";
const LOGOUT: &str = "/protocol/openid-connect/logout";
const CONFIRM: &str = "/login-actions/logout";
/// The title of the logged-out page.
const SIGNED_OUT: &str = "Signed out";
const SAML_REQUEST: &str = "SAMLRequest";
const PROTOCOL_NS: &str = "urn:oasis:names:tc:SAML:2.0:protocol";
const ASSERTION_NS: &str = "urn:oasis:names:tc:SAML:2.0:assertion";
const DEFLATE_LEVEL: u8 = 6;
const DESCRIPTOR: &str = "/descriptor";
/// The attributes the provider's assertions carry, and the profile fields they fill.
const PROFILE: [(&str, UserField, &str); 3] = [
    ("mail", UserField::Email, "email"),
    ("givenName", UserField::FirstName, "firstName"),
    ("surname", UserField::LastName, "lastName"),
];

/// Where the realm takes the provider's answers.
fn endpoint() -> String {
    format!("{MAIN}/broker/{ALIAS}/endpoint")
}

fn certificate(keys: &KeyRing) -> X509Certificate {
    X509Certificate::new(
        keys.signer(KeyAlgorithm::Rs256)
            .and_then(|key| key.certificate())
            .unwrap()
            .to_base64(),
    )
}

/// The realm `idp` with the user jane, its service provider the realm `main`, which signs its
/// requests and takes logout responses at its broker endpoint; `main` with a client and the
/// provider `upstream`, whose attributes fill the profiles of its users and which logs them
/// out.
async fn server() -> Router {
    server_sending(Assertions::Plain).await
}

/// How the provider sends its assertions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Assertions {
    Plain,
    /// Encrypted for the realm `main`, which takes no others.
    Encrypted,
}

/// The server of [`server`], the provider sending `assertions`.
async fn server_sending(assertions: Assertions) -> Router {
    let store: Arc<dyn Store> = open_store(&StorageConfig::Memory, Some(CacheConfig::default()))
        .await
        .unwrap();
    let now = Utc::now();
    let tenant = Tenant::new(TenantId::generate(), "acme".parse().unwrap(), now);
    let main_id = RealmId::generate();
    let main_keys = default_keys(tenant.context().realm(main_id), now)
        .await
        .unwrap();
    let main_ring = KeyRing::load(&main_keys).unwrap();
    let (tenant, main) = provision_tenant(
        store.as_ref(),
        tenant,
        main_id,
        "main".parse().unwrap(),
        main_keys,
    )
    .await
    .unwrap();
    let tx = store.begin(tenant.context()).await.unwrap();
    let idp_keys = provider_realm(tx.as_ref(), &tenant, &main_ring, assertions).await;
    consumer_realm(tx.as_ref(), &main, &idp_keys, assertions).await;
    tx.commit().await.unwrap();
    let config = ServerConfig {
        brokering: Some(BrokeringConfig {
            allow_http: true,
            ..BrokeringConfig::default()
        }),
        ..ServerConfig::default()
    };
    let oidc = OidcServices::for_config(&config).unwrap();
    app(AppState::new(store, config).with_oidc(oidc))
}

/// Stores the realm `idp` with jane and its service provider `main`, whose requests the key of
/// `main_keys` signs and which gets `assertions`; returns the keys of `idp`.
async fn provider_realm(
    tx: &dyn TenantTransaction,
    tenant: &Tenant,
    main_keys: &KeyRing,
    assertions: Assertions,
) -> KeyRing {
    let now = Utc::now();
    let idp_id = RealmId::generate();
    let keys = default_keys(tenant.context().realm(idp_id), now)
        .await
        .unwrap();
    let ring = KeyRing::load(&keys).unwrap();
    let idp = create_realm(
        tx,
        RealmBlueprint::new(Realm::new(idp_id, tenant.context(), "idp".parse().unwrap())),
        keys,
    )
    .await
    .unwrap();
    let service_provider = PROFILE.into_iter().fold(
        Client::new(
            ClientId::generate(),
            idp.context(),
            [ORIGIN, MAIN].concat().parse().unwrap(),
        )
        .with_saml(SamlSettings {
            requests: RequestSigning::Required {
                certificates: vec![certificate(main_keys)],
            },
            logout: SamlEndpoints {
                post: None,
                redirect: Some(Url::parse(&[ORIGIN, &endpoint()].concat()).unwrap()),
            },
            encryption: match assertions {
                Assertions::Plain => AssertionEncryption::Disabled,
                Assertions::Encrypted => AssertionEncryption::Enabled {
                    certificate: X509Certificate::new(
                        main_keys
                            .encrypted_for()
                            .and_then(DecryptionKey::certificate)
                            .unwrap()
                            .to_base64(),
                    ),
                    method: AssertionCipher::Aes256Gcm,
                },
            },
            ..SamlSettings::new(Url::parse(&[ORIGIN, &endpoint()].concat()).unwrap())
        }),
        |client, (name, field, _)| {
            let mapper = ProtocolMapper::new(
                Mapping::SamlAttribute(SamlAttributeMapping {
                    value: SamlValue::User { field },
                    attribute: SamlAttribute {
                        name: name.to_owned(),
                        friendly_name: None,
                        name_format: AttributeNameFormat::Basic,
                        values: AttributeValues::OneAttribute,
                    },
                }),
                [TokenTarget::SamlAssertion],
            );
            client.with_mapper(name.parse().unwrap(), mapper)
        },
    );
    tx.clients().create(service_provider).await.unwrap();
    let jane = tx
        .users()
        .create(complete_profile(User::new(
            UserId::generate(),
            idp.context(),
            "jane".parse().unwrap(),
            now,
        )))
        .await
        .unwrap();
    tx.credentials()
        .create(Credential::new(
            CredentialId::generate(),
            idp.context(),
            jane.id,
            CredentialData::Password(PasswordHashing::default().hash(PASSWORD).unwrap()),
            now,
        ))
        .await
        .unwrap();
    ring
}

/// Stores the client `spa` of `main` and its provider `upstream`, signing with the key of
/// `idp_keys`, with mappers of its attributes to the profile.
async fn consumer_realm(
    tx: &dyn TenantTransaction,
    main: &Realm,
    idp_keys: &KeyRing,
    assertions: Assertions,
) {
    let client = main.defaults.client_scopes.iter().fold(
        Client::new(ClientId::generate(), main.context(), "spa".parse().unwrap()).with_oidc(
            OidcSettings {
                grant_types: [GrantType::AuthorizationCode].into(),
                redirect_uris: BTreeSet::from([Url::parse(REDIRECT_URI).unwrap()]),
                ..OidcSettings::default()
            },
        ),
        |client, (id, binding)| client.with_scope(*id, *binding),
    );
    tx.clients().create(client).await.unwrap();
    let upstream = SamlProviderConfig {
        entity_id: [ORIGIN, IDP].concat(),
        single_sign_on: SamlService {
            url: Url::parse(&[ORIGIN, IDP, SAML].concat()).unwrap(),
            binding: SamlBinding::HttpRedirect,
        },
        single_logout: Some(SamlService {
            url: Url::parse(&[ORIGIN, IDP, SAML].concat()).unwrap(),
            binding: SamlBinding::HttpRedirect,
        }),
        certificates: vec![certificate(idp_keys)],
        signatures: ProviderSignatures::default(),
        requests: SignedRequests::Signed { algorithm: None },
        encrypted_assertions: assertions == Assertions::Encrypted,
        name_id: None,
        principal: SamlPrincipal::NameId,
        force_authn: false,
        clock_skew: Duration::ZERO,
    };
    tx.identity_providers()
        .create(IdentityProvider::new(
            IdentityProviderId::generate(),
            main.context(),
            ALIAS.parse().unwrap(),
            upstream.into(),
        ))
        .await
        .unwrap();
    for (claim, _, attribute) in PROFILE {
        tx.identity_provider_mappers()
            .create(IdentityProviderMapper::new(
                IdentityProviderMapperId::generate(),
                main.context(),
                ALIAS.parse().unwrap(),
                claim.parse().unwrap(),
                IdpMapping::ClaimToAttribute(IdpClaimToAttribute {
                    claim: claim.parse().unwrap(),
                    attribute: AttributeName::parse(attribute).unwrap(),
                }),
            ))
            .await
            .unwrap();
    }
}

struct Answer {
    status: StatusCode,
    cookies: Vec<String>,
    location: Option<Url>,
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
        .and_then(|value| Url::parse(value).ok());
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    Answer {
        status,
        cookies,
        location,
        body: String::from_utf8_lossy(&bytes).into_owned(),
    }
}

fn encoded<'a>(pairs: impl IntoIterator<Item = (&'a str, &'a str)>) -> String {
    url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(pairs)
        .finish()
}

/// The value of the attribute after `marker` in `html`, unescaped.
fn attribute_after(html: &str, marker: &str) -> String {
    html.split(marker)
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .unwrap_or_else(|| panic!("{marker} in {html}"))
        .replace(ESCAPED_SLASH, "/")
        .replace(ESCAPED_AMPERSAND, "&")
}

/// The value of the form field `name` on the page `html`.
fn field(html: &str, name: &str) -> String {
    attribute_after(html, &format!("name=\"{name}\" value=\""))
}

/// The page `answer` posts its form to the realm's endpoint; returns the posted fields.
fn posted_to_endpoint(answer: &Answer, fields: &[&str]) -> Vec<(String, String)> {
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    assert_eq!(
        attribute_after(&answer.body, "action=\""),
        [ORIGIN, &endpoint()].concat()
    );
    fields
        .iter()
        .map(|name| ((*name).to_owned(), field(&answer.body, name)))
        .collect()
}

async fn get(app: &Router, url: &Url, cookies: &[String]) -> Answer {
    let target = url.query().map_or_else(
        || url.path().to_owned(),
        |query| [url.path(), "?", query].concat(),
    );
    send(
        app,
        Request::get(target)
            .header(COOKIE, cookies.join("; "))
            .body(Body::empty())
            .unwrap(),
    )
    .await
}

async fn post(app: &Router, path: &str, fields: &[(String, String)], cookies: &[String]) -> Answer {
    send(
        app,
        Request::post(path)
            .header(CONTENT_TYPE, MediaType::FormUrlEncoded.as_str())
            .header(COOKIE, cookies.join("; "))
            .body(Body::from(encoded(
                fields
                    .iter()
                    .map(|(name, value)| (name.as_str(), value.as_str())),
            )))
            .unwrap(),
    )
    .await
}

/// Signs in on the provider's login page `page` as jane.
async fn signed_in(app: &Router, page: &Answer) -> Answer {
    let action = Url::parse(&attribute_after(&page.body, "action=\"")).unwrap();
    let token = field(&page.body, "form_token");
    send(
        app,
        Request::post(action.path())
            .header(CONTENT_TYPE, MediaType::FormUrlEncoded.as_str())
            .header("origin", "null")
            .header("sec-fetch-site", "same-origin")
            .header(COOKIE, page.cookies.join("; "))
            .body(Body::from(encoded([
                ("username", "jane"),
                ("password", PASSWORD),
                ("form_token", token.as_str()),
            ])))
            .unwrap(),
    )
    .await
}

/// A login through the provider up to its response, posted to the realm by the provider's
/// page: the response's fields, with the cookies the realm and the provider gave the browser.
struct Answered {
    response: Vec<(String, String)>,
    main: Vec<String>,
    idp: Vec<String>,
}

/// The client's login through the provider up to the provider's response.
async fn answered(app: &Router) -> Answered {
    let started = authorized(app, &[(param::IDP_HINT, ALIAS)], &[]).await;
    assert_eq!(started.status, StatusCode::SEE_OTHER, "{}", started.body);
    let at_provider = started.location.unwrap();
    assert_eq!(at_provider.path(), [IDP, SAML].concat());
    assert!(
        at_provider
            .query_pairs()
            .any(|(name, _)| name == "Signature")
    );
    let page = get(app, &at_provider, &[]).await;
    assert!(page.body.contains("form_token"), "{}", page.body);
    let answer = signed_in(app, &page).await;
    Answered {
        response: posted_to_endpoint(&answer, &[SAML_RESPONSE, RELAY_STATE]),
        main: started.cookies,
        idp: page.cookies.into_iter().chain(answer.cookies).collect(),
    }
}

#[tokio::test]
async fn browsers_sign_in_through_a_saml_provider() {
    let app = server().await;
    let Answered {
        response,
        main: jar,
        ..
    } = answered(&app).await;

    let crossed = post(&app, &endpoint(), &response, &[]).await;
    let reposted = posted_to_endpoint(&crossed, &[SAML_RESPONSE, RELAY_STATE, REPOSTED]);
    assert_eq!(reposted[..2], response[..]);
    let done = post(&app, &endpoint(), &reposted, &jar).await;
    assert_eq!(done.status, StatusCode::SEE_OTHER, "{}", done.body);
    let back = done.location.unwrap();
    assert!(back.as_str().starts_with(REDIRECT_URI));
    assert!(back.query_pairs().any(|(name, _)| name == param::CODE));
    assert!(
        done.cookies
            .iter()
            .any(|cookie| cookie.starts_with("KC_IDENTITY="))
    );

    let replayed = post(&app, &endpoint(), &reposted, &jar).await;
    assert_eq!(replayed.status, StatusCode::SEE_OTHER, "{}", replayed.body);
    assert_eq!(replayed.location.unwrap().path(), [IDP, SAML].concat());
}

#[tokio::test]
async fn responses_posted_with_the_cookies_are_taken_at_once() {
    let app = server().await;
    let answered = answered(&app).await;
    let done = post(&app, &endpoint(), &answered.response, &answered.main).await;
    assert_eq!(done.status, StatusCode::SEE_OTHER, "{}", done.body);
    assert!(done.location.unwrap().as_str().starts_with(REDIRECT_URI));
}

/// Whether the cookie `name` is cleared among `cookies`.
fn cleared(cookies: &[String], name: &str) -> bool {
    cookies
        .iter()
        .any(|cookie| cookie.strip_prefix(name) == Some("="))
}

#[tokio::test]
async fn logouts_end_the_session_at_the_saml_provider() {
    let app = server().await;
    let answered = answered(&app).await;
    let done = post(&app, &endpoint(), &answered.response, &answered.main).await;
    assert_eq!(done.status, StatusCode::SEE_OTHER, "{}", done.body);
    let jar: Vec<String> = answered.main.into_iter().chain(done.cookies).collect();

    let asked = get(
        &app,
        &Url::parse(&[ORIGIN, MAIN, LOGOUT].concat()).unwrap(),
        &jar,
    )
    .await;
    assert_eq!(asked.status, StatusCode::OK, "{}", asked.body);
    let confirmation = field(&asked.body, "confirmation");
    let confirmed = send(
        &app,
        Request::post([MAIN, CONFIRM].concat())
            .header(CONTENT_TYPE, MediaType::FormUrlEncoded.as_str())
            .header("origin", ORIGIN)
            .header(COOKIE, jar.join("; "))
            .body(Body::from(encoded([(
                "confirmation",
                confirmation.as_str(),
            )])))
            .unwrap(),
    )
    .await;
    assert_eq!(
        confirmed.status,
        StatusCode::SEE_OTHER,
        "{}",
        confirmed.body
    );
    assert!(cleared(&confirmed.cookies, "KC_IDENTITY"));
    let at_provider = confirmed.location.unwrap();
    assert_eq!(at_provider.path(), [IDP, SAML].concat());
    let request =
        Received::from_redirect(at_provider.query().unwrap(), &Limits::default()).unwrap();
    assert_eq!(request.message(), Some(SamlMessage::LogoutRequest));
    assert!(request.is_signed());

    let answered_logout = get(&app, &at_provider, &answered.idp).await;
    assert_eq!(
        answered_logout.status,
        StatusCode::SEE_OTHER,
        "{}",
        answered_logout.body
    );
    assert!(cleared(&answered_logout.cookies, "KC_IDENTITY"));
    let back = answered_logout.location.unwrap();
    assert_eq!(back.path(), endpoint());

    let forged = back.query_pairs().into_owned().map(|(name, value)| {
        if name == RELAY_STATE {
            (name, "forged".to_owned())
        } else {
            (name, value)
        }
    });
    let forged_back = Url::parse_with_params(&[ORIGIN, back.path()].concat(), forged).unwrap();
    let refused = get(&app, &forged_back, &jar).await;
    assert!(!refused.body.contains(SIGNED_OUT), "{}", refused.body);

    let finished = get(&app, &back, &jar).await;
    assert_eq!(finished.status, StatusCode::OK, "{}", finished.body);
    assert!(finished.body.contains(SIGNED_OUT), "{}", finished.body);

    let again = answered_again(&app, &answered.idp).await;
    assert!(again.body.contains("form_token"), "{}", again.body);
}

/// The provider's page for a new login of the client, with the provider's cookies `idp`.
async fn answered_again(app: &Router, idp: &[String]) -> Answer {
    let started = authorized(app, &[(param::IDP_HINT, ALIAS)], &[]).await;
    get(app, &started.location.unwrap(), idp).await
}

/// The client's authorization request at the realm with `extra` parameters and `cookies`.
async fn authorized(app: &Router, extra: &[(&str, &str)], cookies: &[String]) -> Answer {
    let challenge = s256_challenge(VERIFIER);
    let query = encoded(
        [
            (param::CLIENT_ID, "spa"),
            (param::RESPONSE_TYPE, response_type::CODE),
            (param::REDIRECT_URI, REDIRECT_URI),
            (param::SCOPE, "openid"),
            (param::CODE_CHALLENGE, challenge.as_str()),
            (param::CODE_CHALLENGE_METHOD, pkce::S256),
        ]
        .into_iter()
        .chain(extra.iter().copied()),
    );
    send(
        app,
        Request::get(format!("{MAIN}/protocol/openid-connect/auth?{query}"))
            .header(COOKIE, cookies.join("; "))
            .body(Body::empty())
            .unwrap(),
    )
    .await
}

/// Signs in at the client through the provider: the cookies of the realm and of the provider.
async fn signed_in_through_provider(app: &Router) -> (Vec<String>, Vec<String>) {
    let answered = answered(app).await;
    let done = post(app, &endpoint(), &answered.response, &answered.main).await;
    assert_eq!(done.status, StatusCode::SEE_OTHER, "{}", done.body);
    (
        answered.main.into_iter().chain(done.cookies).collect(),
        answered.idp,
    )
}

/// Logs out of `realm` through its confirmation page, with `cookies`.
async fn logged_out_at(app: &Router, realm: &str, cookies: &[String]) -> Answer {
    let asked = get(
        app,
        &Url::parse(&[ORIGIN, realm, LOGOUT].concat()).unwrap(),
        cookies,
    )
    .await;
    assert_eq!(asked.status, StatusCode::OK, "{}", asked.body);
    let confirmation = field(&asked.body, "confirmation");
    send(
        app,
        Request::post([realm, CONFIRM].concat())
            .header(CONTENT_TYPE, MediaType::FormUrlEncoded.as_str())
            .header("origin", ORIGIN)
            .header(COOKIE, cookies.join("; "))
            .body(Body::from(encoded([(
                "confirmation",
                confirmation.as_str(),
            )])))
            .unwrap(),
    )
    .await
}

#[tokio::test]
async fn providers_end_the_sessions_they_started() {
    let app = server().await;
    let (main, idp) = signed_in_through_provider(&app).await;

    let at_provider = logged_out_at(&app, IDP, &idp).await;
    assert_eq!(at_provider.status, StatusCode::OK, "{}", at_provider.body);
    let notice = Url::parse(&attribute_after(&at_provider.body, "<iframe src=\"")).unwrap();
    assert_eq!(notice.path(), endpoint());

    let answer = get(&app, &notice, &[]).await;
    assert_eq!(answer.status, StatusCode::SEE_OTHER, "{}", answer.body);
    let back = answer.location.unwrap();
    assert_eq!(back.path(), [IDP, SAML].concat());
    let response = Received::from_redirect(back.query().unwrap(), &Limits::default()).unwrap();
    assert_eq!(response.message(), Some(SamlMessage::LogoutResponse));
    assert!(response.is_signed());

    let replayed = get(&app, &notice, &[]).await;
    assert_ne!(
        replayed.status,
        StatusCode::SEE_OTHER,
        "{:?}",
        replayed.location
    );

    let again = authorized(&app, &[], &main).await;
    assert_ne!(again.status, StatusCode::SEE_OTHER, "{:?}", again.location);
    assert!(again.body.contains("form_token"), "{}", again.body);
}

#[tokio::test]
async fn unsigned_logout_requests_of_providers_are_refused() {
    let app = server().await;
    let (main, _) = signed_in_through_provider(&app).await;
    let xml = format!(
        "<samlp:LogoutRequest xmlns:samlp=\"{PROTOCOL_NS}\" xmlns:saml=\"{ASSERTION_NS}\" \
         ID=\"_forged\" Version=\"2.0\" IssueInstant=\"{}\">\
         <saml:Issuer>{ORIGIN}{IDP}</saml:Issuer><saml:NameID>jane</saml:NameID>\
         </samlp:LogoutRequest>",
        Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true)
    );
    let message = base64(&compress_to_vec(xml.as_bytes(), DEFLATE_LEVEL));
    let forged = Url::parse_with_params(
        &[ORIGIN, &endpoint()].concat(),
        [(SAML_REQUEST, message.as_str())],
    )
    .unwrap();
    let refused = get(&app, &forged, &main).await;
    assert_ne!(
        refused.status,
        StatusCode::SEE_OTHER,
        "{:?}",
        refused.location
    );

    let still = authorized(&app, &[], &main).await;
    assert_eq!(still.status, StatusCode::SEE_OTHER, "{}", still.body);
    assert!(still.location.unwrap().as_str().starts_with(REDIRECT_URI));
}

#[tokio::test]
async fn the_realm_describes_itself_to_its_providers() {
    let app = server().await;
    let described = get(
        &app,
        &Url::parse(&[ORIGIN, &endpoint(), DESCRIPTOR].concat()).unwrap(),
        &[],
    )
    .await;
    assert_eq!(described.status, StatusCode::OK, "{}", described.body);
    let metadata = parse(described.body.as_bytes(), &Limits::default()).unwrap();
    let provider = ServiceProvider::from_metadata(&metadata).unwrap();
    assert_eq!(provider.entity_id.as_str(), [ORIGIN, MAIN].concat());
    let endpoint = Url::parse(&[ORIGIN, &endpoint()].concat()).unwrap();
    assert_eq!(
        provider.settings.assertion_consumers.post.as_ref(),
        Some(&endpoint)
    );
    assert_eq!(provider.settings.logout.redirect.as_ref(), Some(&endpoint));
    assert!(matches!(
        provider.settings.requests,
        RequestSigning::Required { .. }
    ));

    let unknown = get(
        &app,
        &Url::parse(&[ORIGIN, MAIN, "/broker/nobody/endpoint", DESCRIPTOR].concat()).unwrap(),
        &[],
    )
    .await;
    assert_eq!(unknown.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn encrypted_assertions_sign_users_in() {
    let app = server_sending(Assertions::Encrypted).await;
    let answered = answered(&app).await;
    let (_, response) = &answered.response[0];
    let xml = String::from_utf8(kc_crypto::from_base64(response).unwrap()).unwrap();
    assert!(xml.contains("EncryptedAssertion"), "{xml}");
    assert!(!xml.contains("<saml:Assertion"), "{xml}");
    let done = post(&app, &endpoint(), &answered.response, &answered.main).await;
    assert_eq!(done.status, StatusCode::SEE_OTHER, "{}", done.body);
    assert!(done.location.unwrap().as_str().starts_with(REDIRECT_URI));

    let described = get(
        &app,
        &Url::parse(&[ORIGIN, &endpoint(), DESCRIPTOR].concat()).unwrap(),
        &[],
    )
    .await;
    let metadata = parse(described.body.as_bytes(), &Limits::default()).unwrap();
    let provider = ServiceProvider::from_metadata(&metadata).unwrap();
    assert!(matches!(
        provider.settings.encryption,
        AssertionEncryption::Enabled { .. }
    ));
}
