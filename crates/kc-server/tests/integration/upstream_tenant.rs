//! A second tenant of the same server as the upstream OpenID Provider of the first: the first
//! broker login, linking an existing account at the client's request, logging out through the
//! provider, and an organization of the first signing its users in at the second. Browsers talk to the server in process; the broker reaches the upstream tenant
//! over a real port.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::http::header::{CONTENT_TYPE, COOKIE, LOCATION, ORIGIN, SET_COOKIE};
use axum::http::{HeaderMap, Request, StatusCode};
use http_body_util::BodyExt;
use kc_core::{default_keys, provision_tenant};
use kc_crypto::{PasswordHashing, UnverifiedJws, hash_secret, s256_challenge};
use kc_login::vocabulary::field;
use kc_media::MediaType;
use kc_model::vocabulary::{action_status, required_action, separator};
use kc_model::{
    Client, ClientAuthentication, ClientId, ClientSecret, Credential, CredentialData, CredentialId,
    Email, GrantType, IdentityProvider, IdentityProviderId, IdentityProviderLink, MembershipType,
    OidcProviderConfig, OidcSettings, Organization, OrganizationDomain, OrganizationId,
    ProviderClientAuthentication, ProviderLogout, Realm, RealmId, Secret, StoredSecret, Tenant,
    TenantId, Timestamp, User, UserId,
};
use kc_oidc::vocabulary::{param, pkce, response_type};
use kc_server::config::{BrokeringConfig, CacheConfig, HttpConfig, PublicUrl, StorageConfig};
use kc_server::{AppState, OidcServices, ServerConfig, app, open_store};
use kc_storage::Store;
use tokio::net::TcpListener;
use tower::ServiceExt;
use url::Url;

const DOWNSTREAM_TENANT: &str = "acme";
const DOWNSTREAM_REALM: &str = "main";
const UPSTREAM_TENANT: &str = "upstream";
const UPSTREAM_REALM: &str = "corp";
const DOWNSTREAM: &str = "/t/acme/realms/main";
const UPSTREAM: &str = "/t/upstream/realms/corp";
const PROTOCOL: &str = "/protocol/openid-connect";
const AUTH: &str = "/auth";
const TOKEN: &str = "/token";
const LOGOUT: &str = "/logout";
const LOGOUT_ACTION: &str = "/login-actions/logout";
/// Where the logout confirmation's token starts on the page.
const CONFIRMATION_MARKER: &str = "name=\"confirmation\" value=\"";
const ACTION_ATTRIBUTE: &str = "action=\"";
const TOKEN_VALUE: &str = "name=\"form_token\" value=\"";
const FORM_TOKEN: &str = "form_token";
const ESCAPED_SLASH: &str = "&#x2f;";
const SLASH: &str = "/";
const ATTRIBUTE_END: char = '"';
const QUERY_START: char = '?';
const LOCAL_PORT: &str = "127.0.0.1:0";
const HTTP_ORIGIN: &str = "http://";

const ALIAS: &str = "corp";
const BROKER_ENDPOINT: &str = "/broker/corp/endpoint";
const LOGOUT_RESPONSE: &str = "/broker/corp/logout-response";
/// The downstream realm's client at the upstream realm.
const REALM_CLIENT: &str = "acme";
const REALM_SECRET: &str = "upstream-secret-for-the-acme-realm";
const SPA: &str = "spa";
const REDIRECT_URI: &str = "https://app.example/cb";
const LOGGED_OUT: &str = "https://app.example/logged-out";
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const OPENID: &str = "openid";
/// The token response member holding the ID token.
const ID_TOKEN_MEMBER: &str = "id_token";
const USERNAME_FIELD: &str = "username";
const PASSWORD_FIELD: &str = "password";
const PASSWORD: &str = "correct horse battery staple";
const COOKIE_SEPARATOR: &str = "; ";
const COOKIE_ATTRIBUTES: char = ';';
const COOKIE_VALUE: char = '=';
const COOKIE_EXPIRED: &str = "Max-Age=0";

/// Upstream users, with their profiles complete for the first broker login.
const MAX: &str = "max";
const MAX_EMAIL: &str = "max@corp.example";
const ANN: &str = "ann";
const ANN_EMAIL: &str = "ann@corp.example";
const FIRST_NAME: &str = "Sam";
const LAST_NAME: &str = "Doe";
/// A downstream account that links its upstream identity.
const JANE: &str = "jane";
const JANE_EMAIL: &str = "jane@acme.example";
/// A customer of the downstream realm whose users sign in at `corp`.
const ORGANIZATION: &str = "Acme";
const ORGANIZATION_ALIAS: &str = "acme";
const ORGANIZATION_DOMAIN: &str = "corp.example";
const ORGANIZATION_SCOPE: &str = "openid organization";
const ORGANIZATION_CLAIM: &str = "organization";
const ACCESS_TOKEN_MEMBER: &str = "access_token";

struct Server {
    app: Router,
    store: Arc<dyn Store>,
    base: Url,
    downstream: Tenant,
    downstream_realm: Realm,
    upstream: Tenant,
    upstream_realm: Realm,
}

async fn tenant(store: &dyn Store, name: &str, realm: &str) -> (Tenant, Realm) {
    let now = Timestamp::now();
    let tenant = Tenant::new(TenantId::generate(), name.parse().unwrap(), now);
    let realm_id = RealmId::generate();
    let keys = default_keys(tenant.context().realm(realm_id), now)
        .await
        .unwrap();
    provision_tenant(store, tenant, realm_id, realm.parse().unwrap(), keys)
        .await
        .unwrap()
}

fn with_default_scopes(realm: &Realm, client: Client) -> Client {
    realm
        .defaults
        .client_scopes
        .iter()
        .fold(client, |client, (id, binding)| {
            client.with_scope(*id, *binding)
        })
}

async fn user_with_password(
    store: &dyn Store,
    tenant: &Tenant,
    realm: &Realm,
    name: &str,
    email: &str,
) {
    let tx = store.begin(tenant.context()).await.unwrap();
    let now = Timestamp::now();
    let user = tx
        .users()
        .create(User {
            first_name: Some(FIRST_NAME.to_owned()),
            last_name: Some(LAST_NAME.to_owned()),
            ..User::new(
                UserId::generate(),
                realm.context(),
                name.parse().unwrap(),
                now,
            )
            .with_email(Email::parse(email).unwrap(), true)
        })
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
}

/// The upstream realm: the downstream realm's confidential client, and its users.
async fn upstream_realm(store: &dyn Store, base: &Url) -> (Tenant, Realm) {
    let at = |path: &str| base.join(path).unwrap();
    let (tenant, realm) = tenant(store, UPSTREAM_TENANT, UPSTREAM_REALM).await;
    let tx = store.begin(tenant.context()).await.unwrap();
    let realm_client = with_default_scopes(
        &realm,
        Client::new(
            ClientId::generate(),
            realm.context(),
            REALM_CLIENT.parse().unwrap(),
        )
        .with_oidc(OidcSettings {
            grant_types: [GrantType::AuthorizationCode].into(),
            redirect_uris: BTreeSet::from([at(&[DOWNSTREAM, BROKER_ENDPOINT].concat())]),
            post_logout_redirect_uris: BTreeSet::from([
                at(&[DOWNSTREAM, LOGOUT_RESPONSE].concat()),
            ]),
            ..OidcSettings::default()
        })
        .with_authentication(ClientAuthentication::ClientSecret(ClientSecret::new(
            StoredSecret {
                hash: hash_secret(REALM_SECRET),
                expires_at: None,
            },
        ))),
    );
    tx.clients().create(realm_client).await.unwrap();
    tx.commit().await.unwrap();
    user_with_password(store, &tenant, &realm, MAX, MAX_EMAIL).await;
    user_with_password(store, &tenant, &realm, ANN, ANN_EMAIL).await;
    (tenant, realm)
}

/// The downstream realm: the client, the upstream realm as the provider `corp` logging browsers
/// out too, and a local account.
async fn downstream_realm(store: &dyn Store, base: &Url) -> (Tenant, Realm) {
    let (tenant, realm) = tenant(store, DOWNSTREAM_TENANT, DOWNSTREAM_REALM).await;
    let tx = store.begin(tenant.context()).await.unwrap();
    let spa = with_default_scopes(
        &realm,
        Client::new(ClientId::generate(), realm.context(), SPA.parse().unwrap()).with_oidc(
            OidcSettings {
                grant_types: [GrantType::AuthorizationCode].into(),
                redirect_uris: BTreeSet::from([Url::parse(REDIRECT_URI).unwrap()]),
                post_logout_redirect_uris: BTreeSet::from([Url::parse(LOGGED_OUT).unwrap()]),
                ..OidcSettings::default()
            },
        ),
    );
    tx.clients().create(spa).await.unwrap();
    let config = OidcProviderConfig {
        logout: ProviderLogout::Browser,
        ..OidcProviderConfig::new(
            base.join(UPSTREAM).unwrap().as_str(),
            REALM_CLIENT.parse().unwrap(),
            ProviderClientAuthentication::ClientSecretBasic {
                secret: Secret::new(REALM_SECRET),
            },
        )
    };
    tx.identity_providers()
        .create(IdentityProvider {
            trust_email: true,
            ..IdentityProvider::new(
                IdentityProviderId::generate(),
                realm.context(),
                ALIAS.parse().unwrap(),
                config.into(),
            )
        })
        .await
        .unwrap();
    tx.commit().await.unwrap();
    user_with_password(store, &tenant, &realm, JANE, JANE_EMAIL).await;
    (tenant, realm)
}

/// The server on a local port: `acme/main` signs users in through `upstream/corp`.
async fn server() -> Server {
    let listener = TcpListener::bind(LOCAL_PORT).await.unwrap();
    let address = listener.local_addr().unwrap().to_string();
    let base = Url::parse(&[HTTP_ORIGIN, &address].concat()).unwrap();
    let store = open_store(&StorageConfig::Memory, Some(CacheConfig::default()))
        .await
        .unwrap();
    let (upstream, upstream_realm) = upstream_realm(store.as_ref(), &base).await;
    let (downstream, downstream_realm) = downstream_realm(store.as_ref(), &base).await;
    let config = ServerConfig {
        outbound: crate::common::loopback(),
        http: HttpConfig {
            public_url: PublicUrl::parse(base.as_str()).unwrap(),
            ..HttpConfig::default()
        },
        brokering: Some(BrokeringConfig {
            allow_http: true,
            ..BrokeringConfig::default()
        }),
        ..ServerConfig::default()
    };
    let oidc = OidcServices::for_config(&config).unwrap();
    let app = app(AppState::new(store.clone(), config).with_oidc(oidc));
    let served = app.clone();
    tokio::spawn(async move { axum::serve(listener, served).await });
    Server {
        app,
        store,
        base,
        downstream,
        downstream_realm,
        upstream,
        upstream_realm,
    }
}

struct Response {
    status: StatusCode,
    headers: HeaderMap,
    body: String,
}

impl Response {
    fn location(&self) -> Url {
        Url::parse(self.headers[LOCATION].to_str().unwrap()).unwrap()
    }

    fn query(&self, name: &str) -> Option<String> {
        self.location()
            .query_pairs()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.into_owned())
    }
}

/// A browser keeping the cookies of each tenant apart, as their paths would.
#[derive(Default)]
struct Browser {
    jars: BTreeMap<bool, BTreeMap<String, String>>,
}

fn upstream_path(path: &str) -> bool {
    path.starts_with(UPSTREAM)
}

impl Browser {
    async fn send(&mut self, server: &Server, request: Request<Body>) -> Response {
        let upstream = upstream_path(request.uri().path());
        let response = server.app.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let headers = response.headers().clone();
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        let jar = self.jars.entry(upstream).or_default();
        for cookie in headers
            .get_all(SET_COOKIE)
            .iter()
            .filter_map(|value| value.to_str().ok())
        {
            let pair = cookie.split(COOKIE_ATTRIBUTES).next().unwrap_or_default();
            let Some((name, value)) = pair.split_once(COOKIE_VALUE) else {
                continue;
            };
            if cookie.contains(COOKIE_EXPIRED) {
                jar.remove(name);
            } else {
                jar.insert(name.to_owned(), value.to_owned());
            }
        }
        Response {
            status,
            headers,
            body: String::from_utf8_lossy(&bytes).into_owned(),
        }
    }

    fn cookie(&self, path: &str) -> String {
        self.jars
            .get(&upstream_path(path))
            .map(|jar| {
                jar.iter()
                    .map(|(name, value)| {
                        [name.as_str(), value.as_str()].join(&COOKIE_VALUE.to_string())
                    })
                    .collect::<Vec<_>>()
                    .join(COOKIE_SEPARATOR)
            })
            .unwrap_or_default()
    }

    /// Follows `url`, a page of the server.
    async fn get(&mut self, server: &Server, url: &Url) -> Response {
        let target = &url[url::Position::BeforePath..];
        let request = Request::get(target)
            .header(COOKIE, self.cookie(url.path()))
            .body(Body::empty())
            .unwrap();
        self.send(server, request).await
    }

    async fn post(&mut self, server: &Server, target: &str, fields: &[(&str, &str)]) -> Response {
        let path = target.split(QUERY_START).next().unwrap_or(target);
        let request = Request::post(target)
            .header(CONTENT_TYPE, MediaType::FormUrlEncoded.as_str())
            .header(ORIGIN, server.base.origin().ascii_serialization())
            .header(COOKIE, self.cookie(path))
            .body(Body::from(encoded(fields)))
            .unwrap();
        self.send(server, request).await
    }

    /// Answers the login page `page` of the realm at `realm` with a password.
    async fn sign_in(
        &mut self,
        server: &Server,
        realm: &str,
        page: &Response,
        user: &str,
    ) -> Response {
        self.answer(
            server,
            realm,
            page,
            &[(USERNAME_FIELD, user), (PASSWORD_FIELD, PASSWORD)],
        )
        .await
    }

    /// Answers the form of the login page `page` of the realm at `realm` with `fields`.
    async fn answer(
        &mut self,
        server: &Server,
        realm: &str,
        page: &Response,
        fields: &[(&str, &str)],
    ) -> Response {
        assert_eq!(
            page.status,
            StatusCode::OK,
            "a login page expected: {}",
            page.body
        );
        let value = |marker: &str| {
            page.body
                .split(marker)
                .nth(1)
                .and_then(|rest| rest.split(ATTRIBUTE_END).next())
                .expect("the page has a login form")
        };
        let action = Url::parse(&value(ACTION_ATTRIBUTE).replace(ESCAPED_SLASH, SLASH)).unwrap();
        assert!(action.path().starts_with(realm));
        let fields: Vec<(&str, &str)> = fields
            .iter()
            .copied()
            .chain([(FORM_TOKEN, value(TOKEN_VALUE))])
            .collect();
        self.post(server, action.path(), &fields).await
    }
}

fn encoded(pairs: &[(&str, &str)]) -> String {
    url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(pairs)
        .finish()
}

/// The client's authorization request at the downstream realm, with `extra` parameters.
fn authorization(server: &Server, extra: &[(&str, &str)]) -> Url {
    authorization_for(server, OPENID, extra)
}

/// The client's authorization request at the downstream realm for `scope`, with `extra`
/// parameters.
fn authorization_for(server: &Server, scope: &str, extra: &[(&str, &str)]) -> Url {
    let challenge = s256_challenge(VERIFIER);
    let query = encoded(
        &[
            (param::CLIENT_ID, SPA),
            (param::RESPONSE_TYPE, response_type::CODE),
            (param::REDIRECT_URI, REDIRECT_URI),
            (param::SCOPE, scope),
            (param::CODE_CHALLENGE, challenge.as_str()),
            (param::CODE_CHALLENGE_METHOD, pkce::S256),
        ]
        .into_iter()
        .chain(extra.iter().copied())
        .collect::<Vec<_>>(),
    );
    let mut url = server
        .base
        .join(&[DOWNSTREAM, PROTOCOL, AUTH].concat())
        .unwrap();
    url.set_query(Some(&query));
    url
}

/// The downstream realm with organizations on and Acme, whose verified domain sends its users
/// to `corp`, which makes them managed members.
async fn with_organization(server: &Server) -> OrganizationId {
    let tx = server
        .store
        .begin(server.downstream.context())
        .await
        .unwrap();
    let ctx = server.downstream_realm.context();
    let realm = tx.realms().get(ctx).await.unwrap().unwrap();
    tx.realms()
        .update(Realm {
            organizations_enabled: true,
            ..realm
        })
        .await
        .unwrap();
    let corp = tx
        .identity_providers()
        .get_by_alias(ctx, &ALIAS.parse().unwrap())
        .await
        .unwrap()
        .unwrap();
    let acme = Organization::new(
        OrganizationId::generate(),
        ctx,
        ORGANIZATION,
        ORGANIZATION_ALIAS.parse().unwrap(),
    )
    .with_identity_provider(
        corp.id,
        IdentityProviderLink {
            auto_membership: true,
            membership_type: MembershipType::Managed,
        },
    )
    .with_domain(
        ORGANIZATION_DOMAIN.parse().unwrap(),
        OrganizationDomain {
            verified: true,
            identity_provider: Some(corp.id),
            auto_redirect: true,
        },
    );
    let acme = tx.organizations().create(acme).await.unwrap();
    tx.commit().await.unwrap();
    acme.id
}

/// How the downstream user `username` belongs to `organization`, if at all.
async fn membership(
    server: &Server,
    organization: OrganizationId,
    username: &str,
) -> Option<MembershipType> {
    let tx = server
        .store
        .begin(server.downstream.context())
        .await
        .unwrap();
    let realm = server.downstream_realm.context();
    let user = tx
        .users()
        .get_by_username(realm, &username.parse().unwrap())
        .await
        .unwrap()?;
    tx.organizations()
        .membership(realm, organization, user.id)
        .await
        .unwrap()
        .map(|member| member.membership_type)
}

fn access_claim(tokens: &serde_json::Value, name: &str) -> serde_json::Value {
    let token = tokens[ACCESS_TOKEN_MEMBER].as_str().unwrap();
    let jws = UnverifiedJws::parse(token).unwrap();
    let claims: serde_json::Value = serde_json::from_slice(jws.untrusted_payload()).unwrap();
    claims[name].clone()
}

/// Redeems the client's code for its tokens.
async fn tokens(server: &Server, code: &str) -> serde_json::Value {
    let mut browser = Browser::default();
    let response = browser
        .post(
            server,
            &[DOWNSTREAM, PROTOCOL, TOKEN].concat(),
            &[
                (param::GRANT_TYPE, GrantType::AuthorizationCode.as_str()),
                (param::CLIENT_ID, SPA),
                (param::CODE, code),
                (param::REDIRECT_URI, REDIRECT_URI),
                (param::CODE_VERIFIER, VERIFIER),
            ],
        )
        .await;
    assert_eq!(response.status, StatusCode::OK, "{}", response.body);
    serde_json::from_str(&response.body).unwrap()
}

/// The upstream subject linked to the downstream user `username`.
async fn linked_subject(server: &Server, username: &str) -> Option<String> {
    let tx = server
        .store
        .begin(server.downstream.context())
        .await
        .unwrap();
    let realm = server.downstream_realm.context();
    let user = tx
        .users()
        .get_by_username(realm, &username.parse().unwrap())
        .await
        .unwrap()?;
    tx.federated_identities()
        .get(realm, user.id, &ALIAS.parse().unwrap())
        .await
        .unwrap()
        .map(|link| link.subject)
}

async fn upstream_id(server: &Server, username: &str) -> String {
    let tx = server.store.begin(server.upstream.context()).await.unwrap();
    tx.users()
        .get_by_username(server.upstream_realm.context(), &username.parse().unwrap())
        .await
        .unwrap()
        .unwrap()
        .id
        .to_string()
}

/// The first broker login: the provider's user gets an account linked to them; returns the
/// client's ID token.
async fn first_broker_login(server: &Server, browser: &mut Browser) -> String {
    let upstream_auth = server
        .base
        .join(&[UPSTREAM, PROTOCOL, AUTH].concat())
        .unwrap();
    let hinted = browser
        .get(server, &authorization(server, &[(param::IDP_HINT, ALIAS)]))
        .await;
    assert_eq!(hinted.status, StatusCode::SEE_OTHER, "{}", hinted.body);
    let at_provider = hinted.location();
    assert_eq!(at_provider.path(), upstream_auth.path());
    let page = browser.get(server, &at_provider).await;
    let answered = browser.sign_in(server, UPSTREAM, &page, MAX).await;
    assert_eq!(answered.status, StatusCode::SEE_OTHER, "{}", answered.body);
    let back = answered.location();
    assert_eq!(back.path(), [DOWNSTREAM, BROKER_ENDPOINT].concat());
    let arrived = browser.get(server, &back).await;
    assert_eq!(arrived.status, StatusCode::SEE_OTHER, "{}", arrived.body);
    assert!(arrived.location().as_str().starts_with(REDIRECT_URI));
    let code = arrived.query(param::CODE).expect("a code for the client");
    assert_eq!(
        linked_subject(server, MAX).await,
        Some(upstream_id(server, MAX).await)
    );
    tokens(server, &code).await[ID_TOKEN_MEMBER]
        .as_str()
        .unwrap()
        .to_owned()
}

/// Linking at the client's request: a downstream account signs in at the provider.
async fn link_at_the_clients_request(server: &Server) {
    let mut browser = Browser::default();
    let login = browser.get(server, &authorization(server, &[])).await;
    let signed_in = browser.sign_in(server, DOWNSTREAM, &login, JANE).await;
    assert_eq!(
        signed_in.status,
        StatusCode::SEE_OTHER,
        "{}",
        signed_in.body
    );
    let action = [
        required_action::IDP_LINK,
        &separator::ACTION_PARAMETER.to_string(),
        ALIAS,
    ]
    .concat();
    let linking = browser
        .get(server, &authorization(server, &[(param::ACTION, &action)]))
        .await;
    assert_eq!(linking.status, StatusCode::SEE_OTHER, "{}", linking.body);
    let page = browser.get(server, &linking.location()).await;
    let answered = browser.sign_in(server, UPSTREAM, &page, ANN).await;
    let linked = browser.get(server, &answered.location()).await;
    assert_eq!(linked.status, StatusCode::SEE_OTHER, "{}", linked.body);
    assert_eq!(
        linked.query(param::ACTION_STATUS).as_deref(),
        Some(action_status::SUCCESS)
    );
    assert_eq!(
        linked_subject(server, JANE).await,
        Some(upstream_id(server, ANN).await)
    );
}

/// Logging out of the downstream realm logs out at the provider too, which asks to confirm
/// since no ID token names its session, then returns to the client.
async fn log_out_through_the_provider(server: &Server, browser: &mut Browser, id_token: &str) {
    let mut logout = server
        .base
        .join(&[DOWNSTREAM, PROTOCOL, LOGOUT].concat())
        .unwrap();
    logout.set_query(Some(&encoded(&[
        (param::ID_TOKEN_HINT, id_token),
        (param::POST_LOGOUT_REDIRECT_URI, LOGGED_OUT),
    ])));
    let leaving = browser.get(server, &logout).await;
    assert_eq!(leaving.status, StatusCode::SEE_OTHER, "{}", leaving.body);
    let at_provider = leaving.location();
    assert_eq!(at_provider.path(), [UPSTREAM, PROTOCOL, LOGOUT].concat());
    let asked = browser.get(server, &at_provider).await;
    assert_eq!(asked.status, StatusCode::OK, "{}", asked.body);
    let confirmation = asked
        .body
        .split(CONFIRMATION_MARKER)
        .nth(1)
        .and_then(|rest| rest.split(ATTRIBUTE_END).next())
        .expect("a logout confirmation");
    let left_provider = browser
        .post(
            server,
            &[UPSTREAM, LOGOUT_ACTION].concat(),
            &[(field::LOGOUT_CONFIRMATION, confirmation)],
        )
        .await;
    assert_eq!(
        left_provider.status,
        StatusCode::SEE_OTHER,
        "{}",
        left_provider.body
    );
    let returned = left_provider.location();
    assert_eq!(returned.path(), [DOWNSTREAM, LOGOUT_RESPONSE].concat());
    let done = browser.get(server, &returned).await;
    assert_eq!(done.status, StatusCode::SEE_OTHER, "{}", done.body);
    assert!(done.location().as_str().starts_with(LOGGED_OUT));
}

#[tokio::test]
async fn a_tenant_of_the_server_is_the_upstream_provider_of_another() {
    let server = server().await;
    let mut browser = Browser::default();
    let id_token = first_broker_login(&server, &mut browser).await;
    link_at_the_clients_request(&server).await;
    log_out_through_the_provider(&server, &mut browser, &id_token).await;

    let again = browser
        .get(
            &server,
            &authorization(&server, &[(param::IDP_HINT, ALIAS)]),
        )
        .await;
    let page = browser.get(&server, &again.location()).await;
    assert_eq!(
        page.status,
        StatusCode::OK,
        "the provider signed the browser out, so it asks for the password again"
    );
    assert!(page.body.contains(TOKEN_VALUE), "{}", page.body);
}

#[tokio::test]
async fn an_organization_signs_its_users_in_through_its_own_provider() {
    let server = server().await;
    let acme = with_organization(&server).await;
    let mut browser = Browser::default();

    let asked = browser
        .get(
            &server,
            &authorization_for(&server, ORGANIZATION_SCOPE, &[]),
        )
        .await;
    let routed = browser
        .answer(&server, DOWNSTREAM, &asked, &[(USERNAME_FIELD, MAX_EMAIL)])
        .await;
    assert_eq!(routed.status, StatusCode::SEE_OTHER, "{}", routed.body);
    let at_provider = routed.location();
    assert_eq!(at_provider.path(), [UPSTREAM, PROTOCOL, AUTH].concat());
    let page = browser.get(&server, &at_provider).await;
    let answered = browser.sign_in(&server, UPSTREAM, &page, MAX).await;
    assert_eq!(answered.status, StatusCode::SEE_OTHER, "{}", answered.body);
    let arrived = browser.get(&server, &answered.location()).await;
    assert_eq!(arrived.status, StatusCode::SEE_OTHER, "{}", arrived.body);
    let code = arrived.query(param::CODE).expect("a code for the client");

    let tokens = tokens(&server, &code).await;
    assert_eq!(
        access_claim(&tokens, ORGANIZATION_CLAIM),
        serde_json::json!([ORGANIZATION_ALIAS])
    );
    assert_eq!(
        membership(&server, acme, MAX).await,
        Some(MembershipType::Managed)
    );
}
