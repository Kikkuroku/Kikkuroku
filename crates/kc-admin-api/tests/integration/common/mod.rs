#![allow(unreachable_pub)]

mod contract;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE, IF_MATCH};
use axum::http::{HeaderMap, HeaderName, Method, Request, StatusCode};
use http_body_util::BodyExt;
use kc_admin_api::transfer::DocumentFormat;
use kc_admin_api::{AdminState, Tenancy, router};
use kc_core::{
    RealmBlueprint, TenantProvisioning, built_in_scope, create_realm, default_keys, provision,
};
use kc_crypto::{KeyRing, PasswordHashing, hash_secret};
use kc_model::vocabulary::{audience, management, scope};
use kc_model::{
    Client, ClientAuthentication, ClientId, ClientIdentifier, ClientSecret, ClientSession,
    DomainName, GrantType, OidcSettings, Realm, RealmId, RealmName, RoleContainer, ScopeBinding,
    SessionKind, StoredSecret, Tenant, TenantAddress, TenantId, TenantName, TimeDelta, Timestamp,
    User, UserId, UserOrigin, UserSession, UserSessionId,
};
use kc_oidc::{AccessToken, Claims, StoredKeys, sign};
use kc_storage::{Page, Store};
use kc_storage_memory::MemoryStore;
use serde_json::Value;
use tower::ServiceExt;

pub const SYSTEM: &str = "system";
pub const ADMIN_REALM: &str = "master";
pub const TENANT: &str = "acme";
pub const REALM: &str = "main";
const PUBLIC_URL: &str = "https://auth.test";
const TOKEN_LIFESPAN: TimeDelta = TimeDelta::minutes(5);
pub const TEST_HASHING: PasswordHashing = PasswordHashing {
    memory_kib: 64,
    iterations: 1,
    parallelism: 1,
};

/// Path-mode tenancy: `/t/{tenant}/...`.
#[derive(Debug)]
pub struct TestTenancy {
    system: TenantName,
    admin_realm: RealmName,
}

impl Tenancy for TestTenancy {
    fn tenant_address(
        &self,
        host: Option<&str>,
        path: &BTreeMap<String, String>,
    ) -> Option<TenantAddress> {
        match path.get("tenant") {
            Some(tenant) => TenantName::parse(tenant).ok().map(TenantAddress::Name),
            None => host
                .and_then(|host| DomainName::parse(host).ok())
                .map(TenantAddress::Domain),
        }
    }

    fn issuer(&self, tenant: &Tenant, realm: &RealmName) -> String {
        match tenant.domains.canonical() {
            Some(canonical) => format!("https://{canonical}/realms/{realm}"),
            None => format!("{PUBLIC_URL}/t/{}/realms/{realm}", tenant.name),
        }
    }

    fn reserves(&self, domain: &DomainName) -> bool {
        PUBLIC_URL.ends_with(domain.as_str())
    }

    fn system_tenant(&self) -> &TenantName {
        &self.system
    }

    fn admin_realm(&self) -> &RealmName {
        &self.admin_realm
    }
}

/// The id of `realm`'s `admin-api` scope, which the clients of test tokens are bound to.
pub fn admin_api(realm: &Realm) -> kc_model::ClientScopeId {
    built_in_scope(realm.id, scope::ADMIN_API)
}

pub struct Harness {
    pub app: Router,
    pub store: Arc<dyn Store>,
    pub tenancy: Arc<TestTenancy>,
}

pub struct Response {
    pub status: StatusCode,
    pub headers: HeaderMap,
    /// The body as JSON, read from JSON or YAML.
    pub body: Value,
    pub bytes: Vec<u8>,
}

impl Response {
    /// The representation's version, as answered in `ETag`.
    pub fn etag(&self) -> Option<&str> {
        self.headers
            .get(axum::http::header::ETAG)
            .and_then(|value| value.to_str().ok())
    }

    /// The `kind` of a problem response.
    pub fn kind(&self) -> &str {
        self.body["kind"].as_str().unwrap_or_default()
    }

    /// The fields named by a validation problem.
    pub fn fields(&self) -> Vec<String> {
        self.body["errors"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|error| error["field"].as_str().map(str::to_owned))
            .collect()
    }
}

impl Harness {
    /// The system tenant with its admin realm and the tenant `acme` with the realm `main`.
    pub async fn new() -> Self {
        Self::configured(|state| state).await
    }

    /// Like [`Harness::new`], with the admin state changed by `configure`.
    pub async fn configured(configure: impl FnOnce(AdminState) -> AdminState) -> Self {
        let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
        let tenancy = Arc::new(TestTenancy {
            system: SYSTEM.parse().unwrap(),
            admin_realm: ADMIN_REALM.parse().unwrap(),
        });
        let state = configure(
            AdminState::new(Arc::clone(&store), tenancy.clone(), Arc::new(StoredKeys))
                .with_password_hashing(TEST_HASHING),
        );
        let harness = Self {
            app: Router::new().nest("/t/{tenant}", router(state)),
            store,
            tenancy,
        };
        harness.tenant(SYSTEM, ADMIN_REALM).await;
        harness.tenant(TENANT, REALM).await;
        harness
    }

    /// A tenant with its first realm; admin realms get the roles of what they administer.
    pub async fn tenant(&self, tenant: &str, realm: &str) -> Tenant {
        let now = Timestamp::now();
        let tenant = Tenant::new(TenantId::generate(), tenant.parse().unwrap(), now);
        let realm = Realm::new(
            RealmId::generate(),
            tenant.context(),
            realm.parse().unwrap(),
        );
        let administration = self.tenancy.administration(&tenant.name, &realm.name);
        let provisioning = TenantProvisioning {
            keys: default_keys(realm.context(), now).await.unwrap(),
            realm: RealmBlueprint::administering(realm, administration),
            admin: None,
            tenant,
        };
        provision(self.store.as_ref(), provisioning)
            .await
            .unwrap()
            .0
    }

    /// Adds a realm (with its built-ins and keys) to an existing tenant.
    pub async fn add_realm(&self, tenant: &str, realm: &str) -> Realm {
        let tenant = self.find_tenant(tenant).await;
        let realm = Realm::new(
            RealmId::generate(),
            tenant.context(),
            realm.parse().unwrap(),
        );
        let keys = default_keys(realm.context(), Timestamp::now())
            .await
            .unwrap();
        let administration = self.tenancy.administration(&tenant.name, &realm.name);
        let tx = self.store.begin(tenant.context()).await.unwrap();
        let blueprint = RealmBlueprint::administering(realm, administration);
        let realm = create_realm(tx.as_ref(), blueprint, keys).await.unwrap();
        tx.commit().await.unwrap();
        realm
    }

    pub async fn find_tenant(&self, name: &str) -> Tenant {
        let sys = self.store.begin_system().await.unwrap();
        let tenant = sys
            .tenants()
            .get_by_name(&name.parse().unwrap())
            .await
            .unwrap()
            .unwrap();
        sys.rollback().await.unwrap();
        tenant
    }

    pub async fn realm(&self, tenant: &str, realm: &str) -> Realm {
        let tenant = self.find_tenant(tenant).await;
        let tx = self.store.begin(tenant.context()).await.unwrap();
        tx.realms()
            .get_by_name(&realm.parse().unwrap())
            .await
            .unwrap()
            .unwrap()
    }

    /// A token of a new confidential client of `realm` whose service account holds the given
    /// `realm-management` roles.
    pub async fn token(&self, tenant: &str, realm: &str, roles: &[&str]) -> String {
        self.shaped_token(tenant, realm, roles, |claims| claims)
            .await
    }

    /// A [`Harness::token`] whose claims `shape` changes before it is signed.
    pub async fn shaped_token(
        &self,
        tenant: &str,
        realm: &str,
        roles: &[&str],
        shape: impl FnOnce(AccessToken) -> AccessToken,
    ) -> String {
        let tenant = self.find_tenant(tenant).await;
        let tx = self.store.begin(tenant.context()).await.unwrap();
        let realm = tx
            .realms()
            .get_by_name(&realm.parse().unwrap())
            .await
            .unwrap()
            .unwrap();
        let ctx = realm.context();
        let client = tx
            .clients()
            .create(
                Client::new(
                    ClientId::generate(),
                    ctx,
                    format!("admin-{}", ClientId::generate()).parse().unwrap(),
                )
                .with_oidc(OidcSettings {
                    grant_types: BTreeSet::from([GrantType::ClientCredentials]),
                    ..OidcSettings::default()
                })
                .with_full_scope()
                .with_scope(admin_api(&realm), ScopeBinding::Default)
                .with_authentication(ClientAuthentication::ClientSecret(ClientSecret::new(
                    StoredSecret {
                        hash: hash_secret("secret"),
                        expires_at: None,
                    },
                ))),
            )
            .await
            .unwrap();
        let user = tx
            .users()
            .create(
                User::new(
                    UserId::generate(),
                    ctx,
                    format!("service-account-{}", client.client_id)
                        .parse()
                        .unwrap(),
                    Timestamp::now(),
                )
                .with_origin(UserOrigin::ServiceAccount(client.id)),
            )
            .await
            .unwrap();
        let management = tx
            .clients()
            .get_by_client_id(ctx, &management::CLIENT_ID.parse().unwrap())
            .await
            .unwrap()
            .unwrap();
        let available = tx
            .roles()
            .list(ctx, RoleContainer::Client(management.id), None, Page::ALL)
            .await
            .unwrap();
        for role in available
            .iter()
            .filter(|r| roles.contains(&r.name.as_str()))
        {
            tx.users().grant_role(ctx, user.id, role.id).await.unwrap();
        }
        let ring = KeyRing::load(&tx.keys().list(ctx).await.unwrap()).unwrap();
        tx.commit().await.unwrap();
        self.signed(&tenant, &realm, &ring, client.client_id, None, shape)
    }

    /// An access token of the user `user` of `tenant/realm`, issued in a new session to a new
    /// client; `full_scope` is the client's.
    pub async fn user_token(
        &self,
        tenant: &str,
        realm: &str,
        user: UserId,
        full_scope: bool,
    ) -> String {
        let tenant = self.find_tenant(tenant).await;
        let tx = self.store.begin(tenant.context()).await.unwrap();
        let realm = tx
            .realms()
            .get_by_name(&realm.parse().unwrap())
            .await
            .unwrap()
            .unwrap();
        let ctx = realm.context();
        let client = tx
            .clients()
            .create(Client {
                full_scope_allowed: full_scope,
                ..Client::new(
                    ClientId::generate(),
                    ctx,
                    format!("app-{}", ClientId::generate()).parse().unwrap(),
                )
                .with_scope(admin_api(&realm), ScopeBinding::Default)
            })
            .await
            .unwrap();
        let now = Timestamp::now();
        let session = tx
            .user_sessions()
            .create(UserSession::new(
                UserSessionId::generate(),
                ctx,
                user,
                SessionKind::Online,
                now,
                now + TOKEN_LIFESPAN,
            ))
            .await
            .unwrap();
        tx.client_sessions()
            .put(ClientSession::new(
                &session,
                client.id,
                now,
                now + TOKEN_LIFESPAN,
            ))
            .await
            .unwrap();
        let ring = KeyRing::load(&tx.keys().list(ctx).await.unwrap()).unwrap();
        tx.commit().await.unwrap();
        self.signed(
            &tenant,
            &realm,
            &ring,
            client.client_id,
            Some(session.id),
            |claims| claims,
        )
    }

    fn signed(
        &self,
        tenant: &Tenant,
        realm: &Realm,
        ring: &KeyRing,
        client_id: ClientIdentifier,
        sid: Option<UserSessionId>,
        shape: impl FnOnce(AccessToken) -> AccessToken,
    ) -> String {
        let now = Timestamp::now();
        let claims = AccessToken {
            iss: self.tenancy.issuer(tenant, &realm.name),
            aud: BTreeSet::from([audience::ADMIN_API.to_owned()]),
            exp: (now + TOKEN_LIFESPAN).unix_seconds(),
            iat: now.unix_seconds(),
            jti: ClientId::generate().to_string(),
            client_id,
            azp: None,
            typ: None,
            sid,
            scope: String::new(),
            act: None,
            may_act: None,
            cnf: None,
            authorization: None,
            claims: Claims::new(),
        };
        sign(
            &shape(claims),
            ring.signer(realm.tokens.signature_algorithm.into())
                .unwrap(),
        )
        .unwrap()
    }

    /// A `realm-admin` token of `acme/main`.
    pub async fn admin(&self) -> String {
        self.token(TENANT, REALM, &[management::role::REALM_ADMIN])
            .await
    }

    pub async fn send(
        &self,
        method: Method,
        path: &str,
        token: Option<&str>,
        body: Option<Value>,
    ) -> Response {
        self.send_with(method, path, token, body, &[]).await
    }

    /// `send` with extra request headers.
    pub async fn send_with(
        &self,
        method: Method,
        path: &str,
        token: Option<&str>,
        body: Option<Value>,
        headers: &[(HeaderName, &str)],
    ) -> Response {
        let body = body.map(|body| (DocumentFormat::Json, body.to_string().into_bytes()));
        self.exchange(method, path, token, body, headers).await
    }

    /// A request with a body in `format`; the answer's body is read in the format its
    /// `Content-Type` names, JSON without one.
    pub async fn exchange(
        &self,
        method: Method,
        path: &str,
        token: Option<&str>,
        body: Option<(DocumentFormat, Vec<u8>)>,
        headers: &[(HeaderName, &str)],
    ) -> Response {
        let body = body.map(|(format, bytes)| (format.media_type(), bytes));
        self.exchange_as(method, path, token, body, headers).await
    }

    /// `exchange` with a body of the media type given.
    pub async fn exchange_as(
        &self,
        method: Method,
        path: &str,
        token: Option<&str>,
        body: Option<(&str, Vec<u8>)>,
        headers: &[(HeaderName, &str)],
    ) -> Response {
        let request = token.into_iter().fold(
            Request::builder().method(method.clone()).uri(path),
            |r, token| r.header(AUTHORIZATION, format!("Bearer {token}")),
        );
        let request = headers
            .iter()
            .fold(request, |r, (name, value)| r.header(name, *value));
        let request = match body {
            Some((media_type, bytes)) => request
                .header(CONTENT_TYPE, media_type)
                .body(Body::from(bytes)),
            None => request.body(Body::empty()),
        }
        .unwrap();
        let response = self.app.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let headers = response.headers().clone();
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        let format = headers
            .get(CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .and_then(DocumentFormat::of_media_type)
            .unwrap_or_default();
        let body = format.parse(&bytes).unwrap_or(Value::Null);
        contract::check(&method, path, status, &body, bytes.is_empty());
        Response {
            status,
            headers,
            body,
            bytes: bytes.to_vec(),
        }
    }

    pub async fn get(&self, path: &str, token: &str) -> Response {
        self.send(Method::GET, path, Some(token), None).await
    }

    pub async fn post(&self, path: &str, token: &str, body: Value) -> Response {
        self.send(Method::POST, path, Some(token), Some(body)).await
    }

    pub async fn put(&self, path: &str, token: &str, body: Value) -> Response {
        self.send(Method::PUT, path, Some(token), Some(body)).await
    }

    /// A `PUT` applying only while the resource is at `if_match`.
    pub async fn put_if(&self, path: &str, token: &str, body: Value, if_match: &str) -> Response {
        self.send_with(
            Method::PUT,
            path,
            Some(token),
            Some(body),
            &[(IF_MATCH, if_match)],
        )
        .await
    }

    pub async fn delete(&self, path: &str, token: &str) -> Response {
        self.send(Method::DELETE, path, Some(token), None).await
    }
}

/// The id of what `admin` creates by posting `body` to the admin path `path`.
pub async fn created_id(harness: &Harness, admin: &str, path: &str, body: Value) -> String {
    let created = harness.post(&admin_path(path), admin, body).await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    created.body["id"].as_str().unwrap().to_owned()
}

/// The admin path of `acme/main` followed by `suffix`.
pub fn admin_path(suffix: &str) -> String {
    format!("/t/{TENANT}/admin/v1/realms/{REALM}{suffix}")
}
