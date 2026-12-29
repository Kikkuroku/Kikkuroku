use kc_core::{default_keys, provision_tenant};
use kc_crypto::{JwsHeader, SigningKey, fingerprint, generate_key, random_token, sign};
use kc_model::{
    Client, ClientId, GrantType, KeyAlgorithm, OidcSettings, Realm, RealmId, RealmKeyId, Tenant,
    TenantId, TimeDelta, Timestamp,
};
use kc_oidc::authorize::{RequestObjectContext, push, resolve, validate};
use kc_oidc::client_auth::NoRemoteJwks;
use kc_oidc::dpop::{DpopKey, ProofTarget, verify_proof};
use kc_oidc::vocabulary::pkce::S256;
use kc_oidc::vocabulary::response_type::CODE;
use kc_oidc::vocabulary::{dpop, param};
use kc_oidc::{OAuthResult, Params, Reason};
use kc_storage::Store;
use kc_storage_memory::MemoryStore;
use serde_json::{Value, json};
use url::Url;

const TOKEN_URL: &str = "https://idp.example/realms/main/protocol/openid-connect/token";
const OTHER_URL: &str = "https://idp.example/realms/main/protocol/openid-connect/userinfo";
const POST: &str = "POST";
const GET: &str = "GET";
const ACCESS_TOKEN: &str = "eyJhbGciOiJFUzI1NiJ9.e30.c2ln";
const QUERY: &str = "?prompt=none#top";
const UNSIGNED_TYPE: &str = "JWT";
const JTI_BYTES: usize = 16;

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

    async fn verify(
        &self,
        proof: &str,
        target: ProofTarget<'_>,
        access_token: Option<&str>,
        now: Timestamp,
    ) -> OAuthResult<DpopKey> {
        let tx = self.store.begin(self.tenant.context()).await.unwrap();
        let verified = verify_proof(
            tx.as_ref(),
            self.realm.context(),
            proof,
            target,
            access_token,
            now,
        )
        .await;
        tx.commit().await.unwrap();
        verified
    }

    fn jkt(&self) -> String {
        self.key.public_jwk().unwrap().thumbprint()
    }
}

/// A key of the client's own, generated like a realm key.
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

fn proof_with(key: &SigningKey, header: &JwsHeader, claims: &Value) -> String {
    sign(header, claims.to_string().as_bytes(), key).unwrap()
}

fn proof(key: &SigningKey, claims: &Value) -> String {
    let header = JwsHeader::for_key(key)
        .with_typ(dpop::PROOF_TYPE)
        .with_jwk(key.public_jwk().unwrap());
    proof_with(key, &header, claims)
}

fn claims(method: &str, url: &str, issued_at: Timestamp) -> Value {
    json!({
        "jti": random_token(JTI_BYTES).unwrap().expose(),
        "htm": method,
        "htu": url,
        "iat": issued_at.unix_seconds(),
    })
}

fn token_target() -> ProofTarget<'static> {
    ProofTarget {
        method: POST,
        url: TOKEN_URL,
    }
}

fn refused(result: OAuthResult<DpopKey>) -> Reason {
    result.unwrap_err().reason().clone()
}

#[tokio::test]
async fn proofs_name_their_key_and_are_used_once() {
    let f = Fixture::new().await;
    let now = Timestamp::now();
    let sent = proof(&f.key, &claims(POST, TOKEN_URL, now));
    let confirmation = f.verify(&sent, token_target(), None, now).await.unwrap();
    assert_eq!(confirmation.jkt, f.jkt());
    assert_eq!(
        refused(f.verify(&sent, token_target(), None, now).await),
        Reason::InvalidDpopProof(dpop::REPLAYED)
    );

    let with_query = proof(&f.key, &claims(POST, &[TOKEN_URL, QUERY].concat(), now));
    assert!(
        f.verify(&with_query, token_target(), None, now)
            .await
            .is_ok()
    );
}

#[tokio::test]
async fn proofs_must_fit_the_request() {
    let f = Fixture::new().await;
    let now = Timestamp::now();
    let cases = [
        (claims(GET, TOKEN_URL, now), dpop::METHOD),
        (claims(POST, OTHER_URL, now), dpop::URL),
        (
            claims(POST, TOKEN_URL, now - TimeDelta::minutes(1)),
            dpop::STALE,
        ),
        (
            claims(POST, TOKEN_URL, now + TimeDelta::minutes(1)),
            dpop::STALE,
        ),
        (json!({"htm": POST, "htu": TOKEN_URL}), dpop::CLAIMS),
    ];
    for (claims, reason) in cases {
        let sent = proof(&f.key, &claims);
        assert_eq!(
            refused(f.verify(&sent, token_target(), None, now).await),
            Reason::InvalidDpopProof(reason),
            "{claims}"
        );
    }
}

#[tokio::test]
async fn proofs_carry_their_public_key_and_type() {
    let f = Fixture::new().await;
    let now = Timestamp::now();
    let other = client_key(&f.realm);
    let claims = claims(POST, TOKEN_URL, now);
    let headers = [
        (
            JwsHeader::for_key(&f.key).with_typ(dpop::PROOF_TYPE),
            dpop::NO_KEY,
        ),
        (
            JwsHeader::for_key(&f.key)
                .with_typ(UNSIGNED_TYPE)
                .with_jwk(f.key.public_jwk().unwrap()),
            dpop::WRONG_TYPE,
        ),
        (
            JwsHeader::for_key(&f.key)
                .with_typ(dpop::PROOF_TYPE)
                .with_jwk(other.public_jwk().unwrap()),
            dpop::SIGNATURE,
        ),
    ];
    for (header, reason) in headers {
        let sent = proof_with(&f.key, &header, &claims);
        assert_eq!(
            refused(f.verify(&sent, token_target(), None, now).await),
            Reason::InvalidDpopProof(reason)
        );
    }
}

#[tokio::test]
async fn proofs_for_resources_hash_the_access_token() {
    let f = Fixture::new().await;
    let now = Timestamp::now();
    let target = ProofTarget {
        method: GET,
        url: OTHER_URL,
    };
    let without = proof(&f.key, &claims(GET, OTHER_URL, now));
    assert_eq!(
        refused(f.verify(&without, target, Some(ACCESS_TOKEN), now).await),
        Reason::InvalidDpopProof(dpop::TOKEN_HASH)
    );
    let hashed = Value::Object(
        claims(GET, OTHER_URL, now)
            .as_object()
            .unwrap()
            .clone()
            .into_iter()
            .chain([(
                "ath".to_owned(),
                json!(fingerprint(ACCESS_TOKEN.as_bytes())),
            )])
            .collect(),
    );
    let with = proof(&f.key, &hashed);
    assert!(
        f.verify(&with, target, Some(ACCESS_TOKEN), now)
            .await
            .is_ok()
    );
}

const REDIRECT_URI: &str = "https://app.example/callback";
const ISSUER: &str = "https://idp.example/realms/main";
const CLIENT_ID: &str = "spa";
const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
const OTHER_JKT: &str = "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs";

impl Fixture {
    async fn client(&self) -> Client {
        let client = Client::new(
            ClientId::generate(),
            self.realm.context(),
            CLIENT_ID.parse().unwrap(),
        )
        .with_oidc(OidcSettings {
            grant_types: [GrantType::AuthorizationCode].into(),
            redirect_uris: [Url::parse(REDIRECT_URI).unwrap()].into(),
            ..OidcSettings::default()
        });
        let tx = self.store.begin(self.tenant.context()).await.unwrap();
        let client = tx.clients().create(client).await.unwrap();
        tx.commit().await.unwrap();
        client
    }

    /// The `dpop_jkt` of the request pushed with `params` and the key of `dpop`.
    async fn pushed_jkt(
        &self,
        client: &Client,
        params: &[(&str, &str)],
        dpop: Option<&DpopKey>,
    ) -> OAuthResult<Option<String>> {
        let now = Timestamp::now();
        let tx = self.store.begin(self.tenant.context()).await.unwrap();
        let pushed = Params::parse(
            params
                .iter()
                .map(|(name, value)| ((*name).to_owned(), (*value).to_owned())),
        )?;
        let objects = RequestObjectContext {
            issuer: ISSUER,
            jwks: &NoRemoteJwks,
            decryption: &[],
            now,
        };
        let pushed = push(tx.as_ref(), &self.realm, client, &pushed, dpop, &objects).await?;
        let reference = Params::parse([
            (param::CLIENT_ID.to_owned(), CLIENT_ID.to_owned()),
            (param::REQUEST_URI.to_owned(), pushed.request_uri),
        ])?;
        let resolved = resolve(tx.as_ref(), &self.realm, Some(client), &reference, &objects)
            .await
            .ok()
            .unwrap()
            .params;
        let scopes = tx.client_scopes().list(self.realm.context()).await?;
        tx.commit().await.unwrap();
        Ok(validate(Some(client), scopes, &resolved)
            .ok()
            .unwrap()
            .oidc()
            .unwrap()
            .dpop_jkt
            .clone())
    }
}

#[tokio::test]
async fn pushed_requests_bind_the_code_to_the_proven_key() {
    let f = Fixture::new().await;
    let client = f.client().await;
    let request = [
        (param::RESPONSE_TYPE, CODE),
        (param::REDIRECT_URI, REDIRECT_URI),
        (param::CODE_CHALLENGE, CHALLENGE),
        (param::CODE_CHALLENGE_METHOD, S256),
    ];
    let proven = DpopKey { jkt: f.jkt() };
    assert_eq!(
        f.pushed_jkt(&client, &request, Some(&proven))
            .await
            .unwrap(),
        Some(f.jkt())
    );
    assert_eq!(f.pushed_jkt(&client, &request, None).await.unwrap(), None);

    let jkt = f.jkt();
    let named = [request.as_slice(), &[(param::DPOP_JKT, jkt.as_str())]].concat();
    assert_eq!(
        f.pushed_jkt(&client, &named, Some(&proven)).await.unwrap(),
        Some(f.jkt())
    );
    let other = [request.as_slice(), &[(param::DPOP_JKT, OTHER_JKT)]].concat();
    assert_eq!(
        f.pushed_jkt(&client, &other, Some(&proven))
            .await
            .unwrap_err()
            .reason(),
        &Reason::InvalidDpopProof(dpop::KEY_MISMATCH)
    );
}
