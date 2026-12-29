//! SAML 2.0 against a reference implementation: `SimpleSAMLphp` in a container, as the identity
//! provider of the realm `main` and as a service provider of the realm `idp`. The test plays the
//! browser: it carries the cookies of both sides and follows redirects and posted forms between
//! them, so the container never reaches the server.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::http::header::{CONTENT_TYPE, COOKIE, LOCATION, SET_COOKIE};
use axum::http::{HeaderMap, Request};
use http_body_util::BodyExt;
use kc_core::{RealmBlueprint, create_realm, default_keys, provision_tenant};
use kc_crypto::{KeyRing, PasswordHashing, s256_challenge};
use kc_media::MediaType;
use kc_model::{
    AttributeName, AttributeNameFormat, AttributeValues, Client, ClientId, Credential,
    CredentialData, CredentialId, Email, GrantType, IdentityProvider, IdentityProviderId,
    IdentityProviderMapper, IdentityProviderMapperId, IdpClaimToAttribute, IdpMapping,
    KeyAlgorithm, MapperContainer, Mapping, OidcSettings, ProtocolMapper, ProviderSignatures,
    Realm, RealmId, RequestSigning, SamlAttribute, SamlAttributeMapping, SamlBinding,
    SamlEndpoints, SamlPrincipal, SamlProviderConfig, SamlService, SamlSettings, SamlValue,
    SignedRequests, Tenant, TenantId, Timestamp, TokenTarget, User, UserField, UserId,
    X509Certificate,
};
use kc_oidc::vocabulary::{param, pkce, response_type};
use kc_server::config::{BrokeringConfig, CacheConfig, StorageConfig};
use kc_server::{AppState, OidcServices, ServerConfig, app, open_store};
use kc_storage::Store;
use reqwest::redirect::Policy;
use testcontainers_modules::testcontainers::core::{IntoContainerPort, WaitFor};
use testcontainers_modules::testcontainers::runners::AsyncRunner;
use testcontainers_modules::testcontainers::{ContainerAsync, GenericImage, ImageExt};
use tower::ServiceExt;
use url::Url;

use crate::common::complete_profile;

const IMAGE: &str = "kenchan0130/simplesamlphp";
const TAG: &str = "1.19.9";
const READY: &str = "resuming normal operations";
const PORT: u16 = 8080;
const LABEL: &str = "kikkuroku.tests";
const LABEL_VALUE: &str = "kc-server";
const AUTHSOURCES: &str = "/var/www/simplesamlphp/config/authsources.php";
const IDP_REMOTE: &str = "/var/www/simplesamlphp/metadata/saml20-idp-remote.php";

/// The server's public URL, which the realms' issuers and entity IDs start with.
const ORIGIN: &str = "http://localhost:8080";
const MAIN: &str = "/t/acme/realms/main";
const IDP: &str = "/t/acme/realms/idp";
const ALIAS: &str = "simplesamlphp";
const REDIRECT_URI: &str = "https://app.example/cb";
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const PASSWORD: &str = "correct horse battery staple";
/// The entity ID of `SimpleSAMLphp`'s service provider.
const SP_ENTITY: &str = "urn:kikkuroku:interop:sp";

/// `SimpleSAMLphp`'s user and the attributes it releases.
const USER: &str = "user1";
const USER_PASSWORD: &str = "password";
const USER_EMAIL: &str = "user1@example.com";
const ATTRIBUTES: [(&str, UserField, &str, &str); 3] = [
    ("email", UserField::Email, "email", USER_EMAIL),
    ("givenName", UserField::FirstName, "firstName", "Ada"),
    ("sn", UserField::LastName, "lastName", "Lovelace"),
];

/// `SimpleSAMLphp` in a container: an identity provider whose service provider is the realm
/// `main`, and a service provider whose identity provider is the realm `idp`, trusting
/// `idp_certificate`.
struct SimpleSamlPhp {
    _container: ContainerAsync<GenericImage>,
    base: Url,
}

impl SimpleSamlPhp {
    async fn started(idp_certificate: &str) -> Self {
        let users = ATTRIBUTES
            .iter()
            .map(|(name, _, _, value)| format!("'{name}' => ['{value}']"))
            .chain([format!("'uid' => ['{USER}']")])
            .collect::<Vec<_>>()
            .join(", ");
        let authsources = format!(
            "<?php\n$config = [\n\
             'admin' => ['core:AdminPassword'],\n\
             'example-userpass' => ['exampleauth:UserPass', '{USER}:{USER_PASSWORD}' => [{users}]],\n\
             'default-sp' => ['saml:SP', 'entityID' => '{SP_ENTITY}', 'idp' => '{ORIGIN}{IDP}', \
             'privatekey' => 'server.pem', 'certificate' => 'server.crt', \
             'sign.authnrequest' => true, 'sign.logout' => true],\n\
             ];\n"
        );
        let idp_remote = format!(
            "<?php\n$metadata['{ORIGIN}{IDP}'] = [\n\
             'SingleSignOnService' => [['Binding' => 'urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect', 'Location' => '{ORIGIN}{IDP}/protocol/saml']],\n\
             'SingleLogoutService' => [['Binding' => 'urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect', 'Location' => '{ORIGIN}{IDP}/protocol/saml']],\n\
             'certData' => '{idp_certificate}',\n\
             ];\n"
        );
        let container = GenericImage::new(IMAGE, TAG)
            .with_wait_for(WaitFor::message_on_stderr(READY))
            .with_exposed_port(PORT.tcp())
            .with_env_var("SIMPLESAMLPHP_SP_ENTITY_ID", [ORIGIN, MAIN].concat())
            .with_env_var(
                "SIMPLESAMLPHP_SP_ASSERTION_CONSUMER_SERVICE",
                [ORIGIN, &endpoint()].concat(),
            )
            .with_copy_to(AUTHSOURCES, authsources.into_bytes())
            .with_copy_to(IDP_REMOTE, idp_remote.into_bytes())
            .with_label(LABEL, LABEL_VALUE)
            .start()
            .await
            .unwrap();
        let port = container.get_host_port_ipv4(PORT.tcp()).await.unwrap();
        Self {
            _container: container,
            base: Url::parse(&format!("http://127.0.0.1:{port}/simplesaml/")).unwrap(),
        }
    }

    fn url(&self, path: &str) -> Url {
        self.base.join(path).unwrap()
    }

    /// The certificate in the identity provider's metadata.
    async fn signing_certificate(&self) -> String {
        let metadata = reqwest::get(self.url("saml2/idp/metadata.php"))
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        metadata
            .split("<ds:X509Certificate>")
            .nth(1)
            .and_then(|rest| rest.split("</ds:X509Certificate>").next())
            .unwrap()
            .to_owned()
    }
}

/// Where the realm `main` takes the provider's answers.
fn endpoint() -> String {
    format!("{MAIN}/broker/{ALIAS}/endpoint")
}

fn certificate(keys: &KeyRing) -> String {
    keys.signer(KeyAlgorithm::Rs256)
        .and_then(|key| key.certificate())
        .unwrap()
        .to_base64()
}

/// The realm `idp` with jane; the realm `main` with the client `spa`; returns the store, both
/// realms and the keys of `idp`.
async fn store() -> (Arc<dyn Store>, Realm, Realm, KeyRing) {
    let store: Arc<dyn Store> = open_store(&StorageConfig::Memory, Some(CacheConfig::default()))
        .await
        .unwrap();
    let now = Timestamp::now();
    let tenant = Tenant::new(TenantId::generate(), "acme".parse().unwrap(), now);
    let main_id = RealmId::generate();
    let main_keys = default_keys(tenant.context().realm(main_id), now)
        .await
        .unwrap();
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
    let idp_id = RealmId::generate();
    let idp_keys = default_keys(tenant.context().realm(idp_id), now)
        .await
        .unwrap();
    let ring = KeyRing::load(&idp_keys).unwrap();
    let idp = create_realm(
        tx.as_ref(),
        RealmBlueprint::new(Realm::new(idp_id, tenant.context(), "idp".parse().unwrap())),
        idp_keys,
    )
    .await
    .unwrap();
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
    tx.commit().await.unwrap();
    (store, main, idp, ring)
}

/// `SimpleSAMLphp`'s service provider as a client of the realm `idp`, releasing jane's e-mail
/// address as `mail`; its requests must be signed with its key, which signs its identity
/// provider's answers too.
async fn with_service_provider(store: &dyn Store, idp: &Realm, ssp: &SimpleSamlPhp) {
    let certificate = ssp.signing_certificate().await;
    let tx = store.begin(idp.context().tenant()).await.unwrap();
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
    let acs = ssp.url("module.php/saml/sp/saml2-acs.php/default-sp");
    let settings = SamlSettings {
        requests: RequestSigning::Required {
            certificates: vec![X509Certificate::new(certificate)],
        },
        logout: SamlEndpoints {
            post: None,
            redirect: Some(ssp.url("module.php/saml/sp/saml2-logout.php/default-sp")),
        },
        ..SamlSettings::new(acs)
    };
    tx.clients()
        .create(
            Client::new(
                ClientId::generate(),
                idp.context(),
                SP_ENTITY.parse().unwrap(),
            )
            .with_saml(settings)
            .with_mapper("mail".parse().unwrap(), mail),
        )
        .await
        .unwrap();
    tx.commit().await.unwrap();
}

/// `SimpleSAMLphp`'s identity provider as the provider `ALIAS` of the realm `main`, trusted
/// with `trusted`, else with the certificate of its metadata; its attributes fill the profiles
/// of the users it brings.
async fn with_identity_provider(
    store: &dyn Store,
    main: &Realm,
    ssp: &SimpleSamlPhp,
    trusted: Option<String>,
) {
    let certificate = match trusted {
        Some(certificate) => certificate,
        None => ssp.signing_certificate().await,
    };
    let tx = store.begin(main.context().tenant()).await.unwrap();
    let provider = SamlProviderConfig {
        entity_id: ssp.url("saml2/idp/metadata.php").to_string(),
        single_sign_on: SamlService {
            url: ssp.url("saml2/idp/SSOService.php"),
            binding: SamlBinding::HttpRedirect,
        },
        single_logout: None,
        certificates: vec![X509Certificate::new(certificate)],
        signatures: ProviderSignatures::default(),
        requests: SignedRequests::Signed { algorithm: None },
        encrypted_assertions: false,
        name_id: None,
        principal: SamlPrincipal::Attribute {
            name: "uid".to_owned(),
        },
        force_authn: false,
        clock_skew: Duration::from_secs(5),
    };
    tx.identity_providers()
        .create(IdentityProvider::new(
            IdentityProviderId::generate(),
            main.context(),
            ALIAS.parse().unwrap(),
            provider.into(),
        ))
        .await
        .unwrap();
    for (claim, _, attribute, _) in ATTRIBUTES {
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
    tx.commit().await.unwrap();
}

fn server(store: Arc<dyn Store>) -> Router {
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

/// A page the browser ended on.
struct Page {
    url: Url,
    status: u16,
    body: String,
}

/// Follows redirects and forms between the server and `SimpleSAMLphp`, keeping each side's
/// cookies.
struct Browser {
    app: Router,
    http: reqwest::Client,
    ours: Vec<String>,
    theirs: Vec<String>,
}

impl Browser {
    fn new(app: Router) -> Self {
        Self {
            app,
            http: reqwest::Client::builder()
                .redirect(Policy::none())
                .build()
                .unwrap(),
            ours: Vec::new(),
            theirs: Vec::new(),
        }
    }

    /// The page `url` ends on once redirects are followed, `form` posted to the first; at the
    /// client's redirect URI, which is not served, the browser stops.
    async fn open(&mut self, url: Url, form: Option<Vec<(String, String)>>) -> Page {
        let mut url = url;
        let mut form = form;
        loop {
            if url.as_str().starts_with(REDIRECT_URI) {
                return Page {
                    url,
                    status: 0,
                    body: String::new(),
                };
            }
            let (status, headers, body) = if url.as_str().starts_with(ORIGIN) {
                self.ours(&url, form.take()).await
            } else {
                self.theirs(&url, form.take()).await
            };
            let jar = if url.as_str().starts_with(ORIGIN) {
                &mut self.ours
            } else {
                &mut self.theirs
            };
            *jar = merged(jar, &headers);
            match headers
                .get(LOCATION)
                .and_then(|location| location.to_str().ok())
                .filter(|_| (300..400).contains(&status))
            {
                Some(location) => url = url.join(location).unwrap(),
                None => return Page { url, status, body },
            }
        }
    }

    /// Submits the form of `page`, its fields with `filled` replacing theirs.
    async fn submit(&mut self, page: &Page, filled: &[(&str, &str)]) -> Page {
        let action = page
            .url
            .join(&unescaped(&attribute(&page.body, "action")))
            .unwrap();
        let fields = inputs(&page.body)
            .into_iter()
            .filter(|(name, _)| !filled.iter().any(|(filled, _)| filled == name))
            .chain(
                filled
                    .iter()
                    .map(|(name, value)| ((*name).to_owned(), (*value).to_owned())),
            )
            .collect();
        self.open(action, Some(fields)).await
    }

    async fn ours(
        &self,
        url: &Url,
        form: Option<Vec<(String, String)>>,
    ) -> (u16, HeaderMap, String) {
        let target = url.as_str().trim_start_matches(ORIGIN);
        let request = match form {
            Some(fields) => Request::post(target)
                .header(CONTENT_TYPE, MediaType::FormUrlEncoded.as_str())
                .header("origin", ORIGIN)
                .header(COOKIE, self.ours.join("; "))
                .body(Body::from(encoded(&fields))),
            None => Request::get(target)
                .header(COOKIE, self.ours.join("; "))
                .body(Body::empty()),
        };
        let response = self.app.clone().oneshot(request.unwrap()).await.unwrap();
        let status = response.status().as_u16();
        let headers = response.headers().clone();
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        (
            status,
            headers,
            String::from_utf8_lossy(&bytes).into_owned(),
        )
    }

    async fn theirs(
        &self,
        url: &Url,
        form: Option<Vec<(String, String)>>,
    ) -> (u16, HeaderMap, String) {
        let request = match form {
            Some(fields) => self
                .http
                .post(url.clone())
                .header(CONTENT_TYPE, MediaType::FormUrlEncoded.as_str())
                .body(encoded(&fields)),
            None => self.http.get(url.clone()),
        };
        let response = request
            .header(COOKIE, self.theirs.join("; "))
            .send()
            .await
            .unwrap();
        let status = response.status().as_u16();
        let headers = response.headers().clone();
        (status, headers, response.text().await.unwrap())
    }
}

/// `jar` with the cookies `headers` set, replacing those of the same name.
fn merged(jar: &[String], headers: &HeaderMap) -> Vec<String> {
    let set: Vec<String> = headers
        .get_all(SET_COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .filter_map(|value| value.split(';').next())
        .map(str::to_owned)
        .collect();
    let name = |cookie: &str| cookie.split('=').next().unwrap_or_default().to_owned();
    let kept: Vec<String> = jar
        .iter()
        .filter(|kept| !set.iter().any(|cookie| name(cookie) == name(kept)))
        .cloned()
        .collect();
    kept.into_iter().chain(set).collect()
}

fn encoded(fields: &[(String, String)]) -> String {
    url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(fields)
        .finish()
}

/// `html` with the entities the pages escape attribute values with replaced.
fn unescaped(html: &str) -> String {
    [
        ("&#x2f;", "/"),
        ("&#x27;", "'"),
        ("&#39;", "'"),
        ("&quot;", "\""),
        ("&lt;", "<"),
        ("&gt;", ">"),
        ("&amp;", "&"),
    ]
    .into_iter()
    .fold(html.to_owned(), |text, (entity, character)| {
        text.replace(entity, character)
    })
}

/// The value of the first attribute `name` in `html`, as written.
fn attribute(html: &str, name: &str) -> String {
    html.split(&format!("{name}=\""))
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .unwrap_or_default()
        .to_owned()
}

/// The named inputs of the first form in `html` with their values.
fn inputs(html: &str) -> Vec<(String, String)> {
    let form = html
        .split("<form")
        .nth(1)
        .and_then(|rest| rest.split("</form>").next())
        .unwrap_or_default();
    form.split("<input")
        .skip(1)
        .filter_map(|input| {
            let tag = input.split('>').next().unwrap_or_default();
            let name = attribute(tag, " name");
            (!name.is_empty()).then(|| (name, unescaped(&attribute(tag, " value"))))
        })
        .collect()
}

/// The client's authorization request at the realm `main`, sent to `SimpleSAMLphp`.
fn authorization() -> Url {
    let challenge = s256_challenge(VERIFIER);
    let query = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs([
            (param::CLIENT_ID, "spa"),
            (param::RESPONSE_TYPE, response_type::CODE),
            (param::REDIRECT_URI, REDIRECT_URI),
            (param::SCOPE, "openid"),
            (param::CODE_CHALLENGE, challenge.as_str()),
            (param::CODE_CHALLENGE_METHOD, pkce::S256),
            (param::IDP_HINT, ALIAS),
        ])
        .finish();
    Url::parse(&format!(
        "{ORIGIN}{MAIN}/protocol/openid-connect/auth?{query}"
    ))
    .unwrap()
}

#[tokio::test]
async fn users_sign_in_to_the_realm_through_simplesamlphp() {
    let (store, main, _, idp_keys) = store().await;
    let ssp = SimpleSamlPhp::started(&certificate(&idp_keys)).await;
    with_identity_provider(store.as_ref(), &main, &ssp, None).await;
    let mut browser = Browser::new(server(Arc::clone(&store)));

    let login = browser.open(authorization(), None).await;
    assert!(
        login.url.as_str().starts_with(ssp.base.as_str()),
        "{}",
        login.url
    );
    assert_eq!(login.status, 200, "{}", login.body);
    let posting = browser
        .submit(&login, &[("username", USER), ("password", USER_PASSWORD)])
        .await;
    assert!(posting.body.contains("SAMLResponse"), "{}", posting.body);
    let back = browser.submit(&posting, &[]).await;

    assert!(
        back.url.as_str().starts_with(REDIRECT_URI),
        "{} {}: {}",
        back.status,
        back.url,
        back.body
    );
    assert!(back.url.query_pairs().any(|(name, _)| name == param::CODE));
    let tx = store.begin(main.context().tenant()).await.unwrap();
    let user = tx
        .users()
        .get_by_email(main.context(), &Email::parse(USER_EMAIL).unwrap())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(user.first_name.as_deref(), Some("Ada"));
    assert_eq!(user.last_name.as_deref(), Some("Lovelace"));
    tx.rollback().await.unwrap();
}

#[tokio::test]
async fn simplesamlphp_signs_users_in_through_the_realm() {
    let (store, _, idp, idp_keys) = store().await;
    let ssp = SimpleSamlPhp::started(&certificate(&idp_keys)).await;
    with_service_provider(store.as_ref(), &idp, &ssp).await;
    let mut browser = Browser::new(server(store));

    let login = browser
        .open(
            ssp.url("module.php/core/authenticate.php?as=default-sp"),
            None,
        )
        .await;
    assert!(login.url.as_str().starts_with(ORIGIN), "{}", login.url);
    assert_eq!(login.status, 200, "{}", login.body);
    let posting = browser
        .submit(&login, &[("username", "jane"), ("password", PASSWORD)])
        .await;
    assert!(posting.body.contains("SAMLResponse"), "{}", posting.body);
    let attributes = browser.submit(&posting, &[]).await;

    assert_eq!(attributes.status, 200, "{}", attributes.body);
    assert!(
        attributes.url.as_str().starts_with(ssp.base.as_str()),
        "{}",
        attributes.url
    );
    assert!(
        attributes.body.contains("jane@example.com"),
        "the realm's attribute reached the service provider: {}",
        attributes.body
    );

    let logged_out = browser
        .open(
            ssp.url("module.php/core/authenticate.php?as=default-sp&logout"),
            None,
        )
        .await;
    assert_eq!(logged_out.status, 200, "{}", logged_out.body);
    assert!(
        logged_out.url.as_str().starts_with(ssp.base.as_str()),
        "back at the service provider: {}",
        logged_out.url
    );
    let again = browser
        .open(
            ssp.url("module.php/core/authenticate.php?as=default-sp"),
            None,
        )
        .await;
    assert!(
        again.url.as_str().starts_with(ORIGIN) && again.body.contains("form_token"),
        "the realm's session ended, so it asks for the password again: {} {}",
        again.url,
        again.body
    );
}

#[tokio::test]
async fn answers_signed_with_another_key_than_the_provider_s_are_refused() {
    let (store, main, _, idp_keys) = store().await;
    let ssp = SimpleSamlPhp::started(&certificate(&idp_keys)).await;
    with_identity_provider(store.as_ref(), &main, &ssp, Some(certificate(&idp_keys))).await;
    let mut browser = Browser::new(server(store));

    let login = browser.open(authorization(), None).await;
    let posting = browser
        .submit(&login, &[("username", USER), ("password", USER_PASSWORD)])
        .await;
    let refused = browser.submit(&posting, &[]).await;

    assert!(
        !refused.url.as_str().starts_with(REDIRECT_URI),
        "no code for the client: {}",
        refused.url
    );
    assert_eq!(refused.status, 400, "{}", refused.body);
}
