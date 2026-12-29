use std::collections::BTreeSet;
use std::sync::{Arc, LazyLock};

use kc_core::{default_keys, provision_tenant};
use kc_crypto::KeyRing;
use kc_model::{
    Client, ClientId, GrantType, OidcSettings, Realm, RealmId, Tenant, TenantId, Timestamp,
};
use kc_oidc::grant::{GrantContext, TokenEndpoint, UNCHECKED};
use kc_oidc::vocabulary::param;
use kc_oidc::{
    AccessToken, IdToken, Issuer, KeySource, MapperRegistry, OAuthResult, Params, RefreshToken,
    StoredKeys, TokenResponse, verify,
};
use kc_storage::Store;
use kc_storage_memory::MemoryStore;
use tokio::runtime::Runtime;
use url::Url;

const ISSUER: &str = "https://idp.example/realms/fuzz";
const REDIRECT_URI: &str = "https://app.example/callback";
const TENANT: &str = "fuzz";
const REALM: &str = "fuzz";
const CLIENT: &str = "app";

/// A realm with its default keys and a public client allowed to use codes and refresh tokens.
struct Fixture {
    runtime: Runtime,
    store: MemoryStore,
    tenant: Tenant,
    realm: Realm,
    client: Client,
    keys: Arc<KeyRing>,
    now: Timestamp,
}

static FIXTURE: LazyLock<Fixture> = LazyLock::new(Fixture::new);

impl Fixture {
    fn new() -> Self {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("a runtime starts");
        let now = Timestamp::now();
        let (store, tenant, realm, client, keys) = runtime.block_on(async {
            let store = MemoryStore::new();
            let tenant = Tenant::new(TenantId::generate(), TENANT.parse().unwrap(), now);
            let realm_id = RealmId::generate();
            let keys = default_keys(tenant.context().realm(realm_id), now)
                .await
                .unwrap();
            let (tenant, realm) =
                provision_tenant(&store, tenant, realm_id, REALM.parse().unwrap(), keys)
                    .await
                    .unwrap();
            let settings = OidcSettings {
                grant_types: BTreeSet::from([
                    GrantType::AuthorizationCode,
                    GrantType::RefreshToken,
                ]),
                redirect_uris: BTreeSet::from([Url::parse(REDIRECT_URI).unwrap()]),
                ..OidcSettings::default()
            };
            let client = Client::new(
                ClientId::generate(),
                realm.context(),
                CLIENT.parse().unwrap(),
            )
            .with_oidc(settings);
            let tx = store.begin(tenant.context()).await.unwrap();
            let client = tx.clients().create(client).await.unwrap();
            let keys = StoredKeys
                .key_ring(tx.as_ref(), realm.context())
                .await
                .unwrap();
            tx.commit().await.unwrap();
            (store, tenant, realm, client, keys)
        });
        Self {
            runtime,
            store,
            tenant,
            realm,
            client,
            keys,
            now,
        }
    }

    async fn exchange(&self, pairs: &[(&str, &str)]) -> OAuthResult<TokenResponse> {
        let tx = self.store.begin(self.tenant.context()).await.unwrap();
        let registry = MapperRegistry::default();
        let ctx = GrantContext {
            tx: tx.as_ref(),
            realm: &self.realm,
            client: &self.client,
            issuer: Issuer {
                url: ISSUER,
                keys: &self.keys,
                now: self.now,
            },
            registry: &registry,
            dpop: None,
            certificate: None,
            accounts: &UNCHECKED,
        };
        let params = Params::parse(
            pairs
                .iter()
                .map(|(name, value)| ((*name).to_owned(), (*value).to_owned())),
        );
        let result = match params {
            Ok(params) => TokenEndpoint::standard().exchange(&ctx, &params).await,
            Err(err) => Err(err),
        };
        tx.rollback().await.unwrap();
        result
    }
}

/// Presents `data` as every kind of token and as an authorization code; none may be accepted.
pub fn token(data: &[u8]) {
    let fixture = &*FIXTURE;
    let text = String::from_utf8_lossy(data);
    assert!(verify::<AccessToken>(&text, &fixture.keys).is_err());
    assert!(verify::<IdToken>(&text, &fixture.keys).is_err());
    assert!(verify::<RefreshToken>(&text, &fixture.keys).is_err());
    fixture.runtime.block_on(async {
        let code = fixture
            .exchange(&[
                (param::GRANT_TYPE, GrantType::AuthorizationCode.as_str()),
                (param::CODE, &text),
                (param::REDIRECT_URI, REDIRECT_URI),
            ])
            .await;
        assert!(code.is_err(), "a fuzzed authorization code was redeemed");
        let refresh = fixture
            .exchange(&[
                (param::GRANT_TYPE, GrantType::RefreshToken.as_str()),
                (param::REFRESH_TOKEN, &text),
            ])
            .await;
        assert!(refresh.is_err(), "a fuzzed refresh token was accepted");
    });
}
