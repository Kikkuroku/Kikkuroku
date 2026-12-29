mod encrypted;

use kc_core::{default_keys, provision_tenant};
use kc_crypto::{JwkSet, JwsHeader, SigningKey, generate_key, sign};
use kc_model::realm::SignatureAlgorithm;
use kc_model::{
    Client, ClientAuthentication, ClientId, GrantType, JwksSource, KeyAlgorithm, OidcSettings,
    Realm, RealmId, RealmKeyId, RequestObjectRequirement, RequestObjects, ResourceIndicator,
    Tenant, TenantId, TimeDelta, Timestamp,
};
use kc_oidc::authorize::{RequestForm, RequestObjectContext, push, resolve, unpacked, validate};
use kc_oidc::client_auth::NoRemoteJwks;
use kc_oidc::vocabulary::pkce::S256;
use kc_oidc::vocabulary::request_object;
use kc_oidc::vocabulary::response_type::CODE;
use kc_oidc::{OAuthResult, Params, Reason};
use kc_storage::Store;
use kc_storage_memory::MemoryStore;
use serde_json::{Value, json};
use url::Url;

const ISSUER: &str = "https://idp.example/realms/main";
const OTHER_ISSUER: &str = "https://other.example/realms/main";
const CLIENT_ID: &str = "app";
const OTHER_CLIENT: &str = "intruder";
const REDIRECT_URI: &str = "https://app.example/callback";
const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
const SIGNED_STATE: &str = "signed-state";
const QUERY_STATE: &str = "query-state";
const MALFORMED: &str = "not-a-jwt";
const RESOURCES: [&str; 2] = ["https://orders.example/api", "https://billing.example/api"];

struct Fixture {
    store: MemoryStore,
    tenant: Tenant,
    realm: Realm,
    key: SigningKey,
}

impl Fixture {
    async fn new() -> Self {
        let store = MemoryStore::new();
        let now = Timestamp::now();
        let tenant = Tenant::new(TenantId::generate(), "acme".parse().unwrap(), now);
        let realm_id = RealmId::generate();
        let keys = default_keys(tenant.context().realm(realm_id), now)
            .await
            .unwrap();
        let (tenant, realm) =
            provision_tenant(&store, tenant, realm_id, "main".parse().unwrap(), keys)
                .await
                .unwrap();
        Self {
            key: client_key(&realm),
            store,
            tenant,
            realm,
        }
    }

    /// The client, verifying request objects with the fixture's key as `objects` says.
    async fn client(&self, objects: RequestObjects) -> Client {
        let keys = JwkSet {
            keys: vec![self.key.public_jwk().unwrap()],
        };
        let client = Client::new(
            ClientId::generate(),
            self.realm.context(),
            CLIENT_ID.parse().unwrap(),
        )
        .with_oidc(OidcSettings {
            grant_types: [GrantType::AuthorizationCode].into(),
            redirect_uris: [Url::parse(REDIRECT_URI).unwrap()].into(),
            request_objects: objects,
            allowed_resources: RESOURCES
                .iter()
                .map(|resource| ResourceIndicator::parse(resource).unwrap())
                .collect(),
            ..OidcSettings::default()
        })
        .with_authentication(ClientAuthentication::PrivateKeyJwt(JwksSource::Inline(
            serde_json::to_string(&keys).unwrap(),
        )));
        let tx = self.store.begin(self.tenant.context()).await.unwrap();
        let client = tx.clients().create(client).await.unwrap();
        tx.commit().await.unwrap();
        client
    }

    async fn push(&self, client: &Client, params: &Params) -> OAuthResult<Params> {
        let now = Timestamp::now();
        let objects = context(now);
        let tx = self.store.begin(self.tenant.context()).await.unwrap();
        let pushed = push(tx.as_ref(), &self.realm, client, params, None, &objects).await;
        let resolved = match pushed {
            Ok(pushed) => {
                let reference =
                    query(&[(kc_oidc::vocabulary::param::REQUEST_URI, &pushed.request_uri)]);
                resolve(tx.as_ref(), &self.realm, Some(client), &reference, &objects)
                    .await
                    .map(|resolved| resolved.params)
                    .map_err(|_| Reason::InvalidRequestUri.into())
            }
            Err(err) => Err(err),
        };
        tx.commit().await.unwrap();
        resolved
    }
}

fn client_key(realm: &Realm) -> SigningKey {
    let stored = generate_key(
        RealmKeyId::generate(),
        realm.context(),
        KeyAlgorithm::Es256,
        Timestamp::now(),
    )
    .unwrap();
    SigningKey::load(&stored).unwrap()
}

fn context(now: Timestamp) -> RequestObjectContext<'static> {
    RequestObjectContext {
        issuer: ISSUER,
        jwks: &NoRemoteJwks,
        decryption: &[],
        now,
    }
}

/// The parameters of a query with `client_id`.
fn query(pairs: &[(&str, &str)]) -> Params {
    Params::parse(
        [(kc_oidc::vocabulary::param::CLIENT_ID, CLIENT_ID)]
            .iter()
            .chain(pairs)
            .map(|(name, value)| ((*name).to_owned(), (*value).to_owned())),
    )
    .unwrap()
}

/// An authorization request as request object claims, valid for ten minutes from `now`.
fn request_claims(now: Timestamp) -> Value {
    json!({
        "iss": CLIENT_ID,
        "aud": ISSUER,
        "client_id": CLIENT_ID,
        "exp": (now + TimeDelta::minutes(10)).unix_seconds(),
        "nbf": now.unix_seconds(),
        "response_type": CODE,
        "redirect_uri": REDIRECT_URI,
        "state": SIGNED_STATE,
        "code_challenge": CHALLENGE,
        "code_challenge_method": S256,
        "max_age": 300,
    })
}

fn with(claims: &Value, name: &str, value: Value) -> Value {
    Value::Object(
        claims
            .as_object()
            .unwrap()
            .clone()
            .into_iter()
            .chain([(name.to_owned(), value)])
            .collect(),
    )
}

fn signed(key: &SigningKey, claims: &Value) -> String {
    sign(&JwsHeader::for_key(key), claims.to_string().as_bytes(), key).unwrap()
}

fn refused<T: std::fmt::Debug>(result: OAuthResult<T>) -> Reason {
    result.unwrap_err().reason().clone()
}

#[tokio::test]
async fn only_the_request_object_counts() {
    let f = Fixture::new().await;
    let client = f.client(RequestObjects::default()).await;
    let now = Timestamp::now();
    let object = signed(&f.key, &request_claims(now));
    let params = query(&[
        (kc_oidc::vocabulary::param::REQUEST, &object),
        (kc_oidc::vocabulary::param::STATE, QUERY_STATE),
    ]);
    let opened = unpacked(&context(now), &client, &params).await.unwrap();
    assert_eq!(opened.form, RequestForm::SignedObject);
    let opened = opened.params;
    assert_eq!(opened.get(kc_oidc::vocabulary::param::REQUEST), None);
    let request = validate(Some(&client), Vec::new(), &opened).unwrap();
    assert_eq!(request.oidc().unwrap().state.as_deref(), Some(SIGNED_STATE));
    assert_eq!(request.max_age.map(|age| age.as_secs()), Some(300));

    let plain = query(&[(kc_oidc::vocabulary::param::STATE, QUERY_STATE)]);
    let sent = unpacked(&context(now), &client, &plain).await.unwrap();
    assert_eq!(sent.form, RequestForm::Parameters);
    assert_eq!(sent.params, plain);
}

#[tokio::test]
async fn request_objects_are_addressed_and_short_lived() {
    let f = Fixture::new().await;
    let client = f.client(RequestObjects::default()).await;
    let now = Timestamp::now();
    let claims = request_claims(now);
    let cases = [
        (
            with(&claims, "iss", json!(OTHER_CLIENT)),
            request_object::ISSUER,
        ),
        (
            with(&claims, "client_id", json!(OTHER_CLIENT)),
            request_object::ISSUER,
        ),
        (
            with(&claims, "aud", json!(OTHER_ISSUER)),
            request_object::AUDIENCE,
        ),
        (
            with(
                &claims,
                "exp",
                json!((now - TimeDelta::minutes(1)).unix_seconds()),
            ),
            request_object::EXPIRED,
        ),
        (
            with(
                &claims,
                "nbf",
                json!((now + TimeDelta::minutes(1)).unix_seconds()),
            ),
            request_object::NOT_YET_VALID,
        ),
        (
            with(
                &claims,
                "exp",
                json!((now + TimeDelta::hours(2)).unix_seconds()),
            ),
            request_object::LIFETIME,
        ),
        (
            with(&claims, "request_uri", json!(REDIRECT_URI)),
            request_object::NESTED,
        ),
        (json!({"iss": CLIENT_ID}), request_object::CLAIMS),
    ];
    for (claims, reason) in cases {
        let params = query(&[(
            kc_oidc::vocabulary::param::REQUEST,
            &signed(&f.key, &claims),
        )]);
        assert_eq!(
            refused(unpacked(&context(now), &client, &params).await),
            Reason::InvalidRequestObject(reason),
            "{claims}"
        );
    }
}

#[tokio::test]
async fn request_objects_without_nbf_expire_within_the_hour_too() {
    let f = Fixture::new().await;
    let client = f.client(RequestObjects::default()).await;
    let now = Timestamp::now();
    let expiring = |after: TimeDelta| {
        let claims: serde_json::Map<String, Value> = request_claims(now)
            .as_object()
            .unwrap()
            .clone()
            .into_iter()
            .filter(|(name, _)| name != "nbf")
            .chain([("exp".to_owned(), json!((now + after).unix_seconds()))])
            .collect();
        query(&[(
            kc_oidc::vocabulary::param::REQUEST,
            &signed(&f.key, &Value::Object(claims)),
        )])
    };
    unpacked(&context(now), &client, &expiring(TimeDelta::minutes(10)))
        .await
        .expect("nbf is optional");
    for after in [TimeDelta::hours(2), TimeDelta::days(3650)] {
        assert_eq!(
            refused(unpacked(&context(now), &client, &expiring(after)).await),
            Reason::InvalidRequestObject(request_object::LIFETIME),
            "{after}"
        );
    }
}

impl Fixture {
    /// What the authorization endpoint makes of `params` sent by the browser.
    async fn sent(&self, client: &Client, params: &Params) -> OAuthResult<Params> {
        let objects = context(Timestamp::now());
        let tx = self.store.begin(self.tenant.context()).await.unwrap();
        let resolved = resolve(tx.as_ref(), &self.realm, Some(client), params, &objects).await;
        tx.commit().await.unwrap();
        match resolved {
            Ok(resolved) => Ok(resolved.params),
            Err(kc_oidc::authorize::AuthorizeError::Show(error)) => Err(error),
            Err(other) => panic!("an error page expected, got {other:?}"),
        }
    }
}

#[tokio::test]
async fn request_objects_with_a_jti_are_taken_once() {
    let f = Fixture::new().await;
    let client = f.client(RequestObjects::default()).await;
    let now = Timestamp::now();
    let naming = |jti: &str| {
        let object = signed(&f.key, &with(&request_claims(now), "jti", json!(jti)));
        query(&[(kc_oidc::vocabulary::param::REQUEST, &object)])
    };
    let replayed = Reason::InvalidRequestObject(request_object::REPLAYED);

    let by_value = naming("by-value");
    f.sent(&client, &by_value).await.unwrap();
    assert_eq!(refused(f.sent(&client, &by_value).await), replayed);
    assert_eq!(
        refused(f.push(&client, &by_value).await),
        replayed,
        "used at the authorization endpoint, refused when pushed"
    );

    let pushed = naming("pushed");
    f.push(&client, &pushed).await.unwrap();
    assert_eq!(refused(f.push(&client, &pushed).await), replayed);

    let unnamed = query(&[(
        kc_oidc::vocabulary::param::REQUEST,
        &signed(&f.key, &request_claims(now)),
    )]);
    f.sent(&client, &unnamed).await.unwrap();
    f.sent(&client, &unnamed)
        .await
        .expect("a jti is not required, and an object without one is not remembered");
}

#[tokio::test]
async fn request_objects_are_signed_by_the_client() {
    let f = Fixture::new().await;
    let now = Timestamp::now();
    let claims = request_claims(now);
    let client = f.client(RequestObjects::default()).await;
    let foreign = client_key(&f.realm);
    let cases = [
        (MALFORMED.to_owned(), request_object::MALFORMED),
        (signed(&foreign, &claims), request_object::SIGNATURE),
    ];
    for (object, reason) in cases {
        let params = query(&[(kc_oidc::vocabulary::param::REQUEST, &object)]);
        assert_eq!(
            refused(unpacked(&context(now), &client, &params).await),
            Reason::InvalidRequestObject(reason)
        );
    }

    let pinned = Client {
        protocol: kc_model::ClientProtocol::OpenIdConnect(Box::new(OidcSettings {
            request_objects: RequestObjects {
                signing_algorithm: Some(SignatureAlgorithm::Rs256),
                ..RequestObjects::default()
            },
            ..client.oidc().unwrap().clone()
        })),
        ..client.clone()
    };
    let params = query(&[(
        kc_oidc::vocabulary::param::REQUEST,
        &signed(&f.key, &claims),
    )]);
    assert_eq!(
        refused(unpacked(&context(now), &pinned, &params).await),
        Reason::InvalidRequestObject(request_object::ALGORITHM)
    );
    let public = Client {
        authentication: ClientAuthentication::None,
        ..client
    };
    assert_eq!(
        refused(unpacked(&context(now), &public, &params).await),
        Reason::InvalidRequestObject(request_object::NO_CLIENT_KEYS)
    );
}

#[tokio::test]
async fn clients_requiring_request_objects_send_them_directly_or_pushed() {
    let f = Fixture::new().await;
    let client = f
        .client(RequestObjects {
            requirement: RequestObjectRequirement::Required,
            ..RequestObjects::default()
        })
        .await;
    let now = Timestamp::now();
    let plain = query(&[
        (kc_oidc::vocabulary::param::RESPONSE_TYPE, CODE),
        (kc_oidc::vocabulary::param::REDIRECT_URI, REDIRECT_URI),
        (kc_oidc::vocabulary::param::CODE_CHALLENGE, CHALLENGE),
        (kc_oidc::vocabulary::param::CODE_CHALLENGE_METHOD, S256),
    ]);
    assert_eq!(
        refused(unpacked(&context(now), &client, &plain).await),
        Reason::RequestObjectRequired
    );
    assert_eq!(
        refused(f.push(&client, &plain).await),
        Reason::RequestObjectRequired
    );
    let object = query(&[(
        kc_oidc::vocabulary::param::REQUEST,
        &signed(&f.key, &request_claims(now)),
    )]);
    let pushed = f.push(&client, &object).await.unwrap();
    assert_eq!(
        pushed.get(kc_oidc::vocabulary::param::STATE),
        Some(SIGNED_STATE)
    );
}

#[tokio::test]
async fn resources_come_as_arrays_in_request_objects_and_survive_pushing() {
    use kc_oidc::vocabulary::param;

    let f = Fixture::new().await;
    let client = f.client(RequestObjects::default()).await;
    let now = Timestamp::now();
    let asked: std::collections::BTreeSet<ResourceIndicator> = RESOURCES
        .iter()
        .map(|resource| ResourceIndicator::parse(resource).unwrap())
        .collect();
    let claims = with(&request_claims(now), param::RESOURCE, json!(RESOURCES));
    let object = query(&[(param::REQUEST, &signed(&f.key, &claims))]);
    let opened = unpacked(&context(now), &client, &object)
        .await
        .unwrap()
        .params;
    assert_eq!(opened.values(param::RESOURCE), RESOURCES);
    let request = validate(Some(&client), Vec::new(), &opened).unwrap();
    assert_eq!(request.oidc().unwrap().resources, asked);

    let pushed = f.push(&client, &object).await.unwrap();
    assert_eq!(pushed.values(param::RESOURCE), RESOURCES);
    let repeated = query(&[
        (param::RESPONSE_TYPE, CODE),
        (param::REDIRECT_URI, REDIRECT_URI),
        (param::CODE_CHALLENGE, CHALLENGE),
        (param::CODE_CHALLENGE_METHOD, S256),
        (param::RESOURCE, RESOURCES[0]),
        (param::RESOURCE, RESOURCES[1]),
    ]);
    let pushed = f.push(&client, &repeated).await.unwrap();
    let request = validate(Some(&client), Vec::new(), &pushed).unwrap();
    assert_eq!(request.oidc().unwrap().resources, asked);
}
