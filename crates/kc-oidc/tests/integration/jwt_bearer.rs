use std::sync::Arc;

use async_trait::async_trait;
use kc_core::{default_keys, provision_tenant};
use kc_crypto::{JwkSet, JwsHeader, SigningKey, generate_key, hash_secret, sign};
use kc_model::realm::SignatureAlgorithm;
use kc_model::vocabulary::{claim, scope};
use kc_model::{
    AssertionGrantSettings, AssertionGrants, AssertionReplay, AssertionTokenExpiry, Client,
    ClientAuthentication, ClientId, ClientSecret, FederatedIdentity, GrantType, IdentityProvider,
    IdentityProviderId, KeyAlgorithm, OidcProviderConfig, OidcSettings,
    ProviderClientAuthentication, Realm, RealmId, RealmKeyId, StoredSecret, Tenant, TenantId,
    TimeDelta, Timestamp, User, UserConsent, UserId,
};
use kc_oidc::endpoint::{EndpointContext, active_access_token};
use kc_oidc::grant::{GrantContext, JwtBearerGrant, ProviderKeys, TokenEndpoint};
use kc_oidc::vocabulary::{grant_assertion, param};
use kc_oidc::{
    AccessToken, IdToken, KeySource, MapperRegistry, OAuthResult, Params, Reason, StoredKeys,
    TokenResponse, verify,
};
use kc_storage::{Store, TenantTransaction};
use kc_storage_memory::MemoryStore;
use serde_json::{Value, json};

const TENANT: &str = "acme";
const REALM: &str = "main";
const ISSUER: &str = "https://sso.example/realms/main";
const TOKEN_PATH: &str = "/protocol/openid-connect/token";
const PROVIDER_ISSUER: &str = "https://idp.example";
const OTHER_ISSUER: &str = "https://elsewhere.example";
const PROVIDER: &str = "corp";
const PROVIDER_CLIENT: &str = "main-realm";
const CLIENT_ID: &str = "backend";
const CLIENT_SECRET: &str = "backend-secret";
const USERNAME: &str = "max";
const SUBJECT: &str = "u-1";
const UNLINKED_SUBJECT: &str = "u-2";
const JTI: &str = "assertion-1";
const OTHER_JTI: &str = "assertion-2";
const REQUIRED_ACTION: &str = "UPDATE_PASSWORD";
const NOT_A_JWT: &str = "not-a-jwt";
/// How long assertions in these tests are valid.
const ASSERTION_SECONDS: i64 = 60;

/// The provider's keys, as the realm fetched them.
struct StaticKeys(JwkSet);

#[async_trait]
impl ProviderKeys for StaticKeys {
    async fn resolve(&self, _: &IdentityProvider) -> OAuthResult<JwkSet> {
        Ok(self.0.clone())
    }
}

struct Fixture {
    store: MemoryStore,
    tenant: Tenant,
    realm: Realm,
    /// The provider signs its assertions with it.
    key: SigningKey,
    provider: IdentityProvider,
    client: Client,
    user: User,
}

fn signing_key(realm: &Realm, algorithm: KeyAlgorithm) -> SigningKey {
    let stored = generate_key(
        RealmKeyId::generate(),
        realm.context(),
        algorithm,
        Timestamp::now(),
    )
    .unwrap();
    SigningKey::load(&stored).unwrap()
}

impl Fixture {
    async fn new() -> Self {
        Self::accepting(AssertionGrantSettings::default()).await
    }

    /// A realm whose provider `corp` accepts assertions as `settings` say, a confidential
    /// client allowed to exchange them, and a user linked to `corp`'s subject `u-1`.
    async fn accepting(settings: AssertionGrantSettings) -> Self {
        let store = MemoryStore::new();
        let now = Timestamp::now();
        let tenant = Tenant::new(TenantId::generate(), TENANT.parse().unwrap(), now);
        let realm_id = RealmId::generate();
        let keys = default_keys(tenant.context().realm(realm_id), now)
            .await
            .unwrap();
        let (tenant, realm) =
            provision_tenant(&store, tenant, realm_id, REALM.parse().unwrap(), keys)
                .await
                .unwrap();
        let key = signing_key(&realm, KeyAlgorithm::Es256);
        let provider = IdentityProvider::new(
            IdentityProviderId::generate(),
            realm.context(),
            PROVIDER.parse().unwrap(),
            OidcProviderConfig {
                assertion_grants: AssertionGrants::Accepted(settings),
                ..OidcProviderConfig::new(
                    PROVIDER_ISSUER,
                    PROVIDER_CLIENT.parse().unwrap(),
                    ProviderClientAuthentication::PrivateKeyJwt {
                        algorithm: SignatureAlgorithm::Rs256,
                    },
                )
            }
            .into(),
        );
        let client = realm.defaults.client_scopes.iter().fold(
            Client::new(
                ClientId::generate(),
                realm.context(),
                CLIENT_ID.parse().unwrap(),
            )
            .with_oidc(OidcSettings {
                grant_types: [GrantType::JwtBearer].into(),
                assertion_providers: [provider.alias.clone()].into(),
                ..OidcSettings::default()
            })
            .with_authentication(ClientAuthentication::ClientSecret(ClientSecret::new(
                StoredSecret {
                    hash: hash_secret(CLIENT_SECRET),
                    expires_at: None,
                },
            ))),
            |client, (id, binding)| client.with_scope(*id, *binding),
        );
        let user = User::new(
            UserId::generate(),
            realm.context(),
            USERNAME.parse().unwrap(),
            now,
        );
        let tx = store.begin(tenant.context()).await.unwrap();
        let provider = tx.identity_providers().create(provider).await.unwrap();
        let client = tx.clients().create(client).await.unwrap();
        let user = tx.users().create(user).await.unwrap();
        tx.federated_identities()
            .create(FederatedIdentity::new(
                realm.context(),
                user.id,
                provider.alias.clone(),
                SUBJECT,
            ))
            .await
            .unwrap();
        tx.commit().await.unwrap();
        Self {
            store,
            tenant,
            realm,
            key,
            provider,
            client,
            user,
        }
    }

    async fn change(&self, f: impl AsyncFnOnce(&dyn TenantTransaction)) {
        let tx = self.store.begin(self.tenant.context()).await.unwrap();
        f(tx.as_ref()).await;
        tx.commit().await.unwrap();
    }

    /// Claims of an assertion about `u-1` for the realm, issued at `now`.
    fn claims(now: Timestamp) -> Value {
        json!({
            claim::ISSUER: PROVIDER_ISSUER,
            claim::SUBJECT: SUBJECT,
            claim::AUDIENCE: ISSUER,
            claim::ISSUED_AT: now.unix_seconds(),
            claim::EXPIRES_AT: now.unix_seconds() + ASSERTION_SECONDS,
            claim::JWT_ID: JTI,
        })
    }

    fn assertion(&self, claims: &Value) -> String {
        signed(&self.key, claims)
    }

    fn endpoint(&self) -> TokenEndpoint {
        let keys = JwkSet {
            keys: vec![self.key.public_jwk().unwrap()],
        };
        TokenEndpoint::standard().with_grant(Arc::new(
            JwtBearerGrant::new(Arc::new(StaticKeys(keys))).with_audience_path(TOKEN_PATH),
        ))
    }

    /// The fixture's client exchanging `assertion` at `now`.
    async fn exchange(&self, assertion: &str, now: Timestamp) -> OAuthResult<TokenResponse> {
        self.exchange_as(&self.client, &self.endpoint(), assertion, None, now)
            .await
    }

    async fn exchange_as(
        &self,
        client: &Client,
        endpoint: &TokenEndpoint,
        assertion: &str,
        scope: Option<&str>,
        now: Timestamp,
    ) -> OAuthResult<TokenResponse> {
        let tx = self.store.begin(self.tenant.context()).await.unwrap();
        let keys = StoredKeys
            .key_ring(tx.as_ref(), self.realm.context())
            .await
            .unwrap();
        let registry = MapperRegistry::default();
        let ctx = GrantContext {
            tx: tx.as_ref(),
            realm: &self.realm,
            client,
            issuer: kc_oidc::Issuer {
                url: ISSUER,
                keys: &keys,
                now,
            },
            registry: &registry,
            dpop: None,
            certificate: None,
            accounts: &kc_oidc::grant::UNCHECKED,
        };
        let params = Params::parse(
            [
                (param::GRANT_TYPE, GrantType::JwtBearer.as_str()),
                (param::ASSERTION, assertion),
            ]
            .into_iter()
            .chain(scope.map(|scope| (param::SCOPE, scope)))
            .map(|(name, value)| (name.to_owned(), value.to_owned())),
        )?;
        let response = endpoint.exchange(&ctx, &params).await;
        if response.is_ok() {
            tx.commit().await.unwrap();
        } else {
            tx.rollback().await.unwrap();
        }
        response
    }

    /// The user an active access token stands for, if it is active at `now`.
    async fn holder(&self, token: &str, now: Timestamp) -> Option<UserId> {
        let tx = self.store.begin(self.tenant.context()).await.unwrap();
        let keys = StoredKeys
            .key_ring(tx.as_ref(), self.realm.context())
            .await
            .unwrap();
        let registry = MapperRegistry::default();
        let ctx = EndpointContext {
            tx: tx.as_ref(),
            realm: &self.realm,
            issuer: kc_oidc::Issuer {
                url: ISSUER,
                keys: &keys,
                now,
            },
            registry: &registry,
        };
        let active = active_access_token(&ctx, token).await.ok();
        tx.rollback().await.unwrap();
        active.map(|active| active.user.id)
    }
}

fn signed(key: &SigningKey, claims: &Value) -> String {
    sign(
        &JwsHeader::for_key(key),
        &serde_json::to_vec(claims).unwrap(),
        key,
    )
    .unwrap()
}

fn with(claims: Value, name: &str, value: Value) -> Value {
    let Value::Object(members) = claims else {
        unreachable!("claims are an object")
    };
    Value::Object(
        members
            .into_iter()
            .chain([(name.to_owned(), value)])
            .collect(),
    )
}

fn refusal(reason: &'static str) -> Reason {
    Reason::InvalidGrantAssertion(reason)
}

fn reason<T: std::fmt::Debug>(result: OAuthResult<T>) -> Reason {
    result.unwrap_err().reason().clone()
}

#[tokio::test]
async fn an_assertion_gets_an_access_token_for_the_linked_user() {
    let f = Fixture::new().await;
    let now = Timestamp::now();
    let response = f
        .exchange(&f.assertion(&Fixture::claims(now)), now)
        .await
        .unwrap();
    assert_eq!(response.refresh_token, None);
    assert_eq!(response.id_token, None);
    let keys = StoredKeys;
    let tx = f.store.begin(f.tenant.context()).await.unwrap();
    let ring = keys.key_ring(tx.as_ref(), f.realm.context()).await.unwrap();
    let token: AccessToken = verify(&response.access_token, &ring).unwrap();
    assert_eq!(token.client_id, f.client.client_id);
    assert_eq!(
        token.claims[claim::SUBJECT],
        Value::String(f.user.id.to_string())
    );
    let sid = token.sid.unwrap();
    let session = tx
        .user_sessions()
        .get(f.realm.context(), sid, now)
        .await
        .unwrap()
        .unwrap();
    tx.rollback().await.unwrap();
    assert_eq!(session.user_id, f.user.id);
    assert_eq!(session.expires_at.unix_seconds(), token.exp);
    assert_eq!(session.browser, None);
    let broker = session.broker.unwrap();
    assert_eq!(broker.identity_provider, f.provider.alias);
    assert_eq!(broker.subject, SUBJECT);
    assert_eq!(f.holder(&response.access_token, now).await, Some(f.user.id));
    let expired = Timestamp::from_unix_seconds(token.exp).unwrap();
    assert_eq!(f.holder(&response.access_token, expired).await, None);
}

#[tokio::test]
async fn openid_adds_an_id_token() {
    let f = Fixture::new().await;
    let now = Timestamp::now();
    let response = f
        .exchange_as(
            &f.client,
            &f.endpoint(),
            &f.assertion(&Fixture::claims(now)),
            Some(scope::OPENID),
            now,
        )
        .await
        .unwrap();
    let tx = f.store.begin(f.tenant.context()).await.unwrap();
    let ring = StoredKeys
        .key_ring(tx.as_ref(), f.realm.context())
        .await
        .unwrap();
    tx.rollback().await.unwrap();
    let id: IdToken = verify(&response.id_token.unwrap(), &ring).unwrap();
    assert_eq!(id.sub, f.user.id);
    assert!(id.at_hash.is_some());
    assert_eq!(response.refresh_token, None);
}

#[tokio::test]
async fn the_audience_is_the_issuer_or_the_token_endpoint_alone() {
    let f = Fixture::new().await;
    let now = Timestamp::now();
    let endpoint = [ISSUER, TOKEN_PATH].concat();
    let for_endpoint = with(Fixture::claims(now), claim::AUDIENCE, json!(endpoint));
    assert!(f.exchange(&f.assertion(&for_endpoint), now).await.is_ok());
    let audiences = [
        json!(OTHER_ISSUER),
        json!([ISSUER, OTHER_ISSUER]),
        json!([]),
    ];
    for audience in audiences {
        let claims = with(
            with(Fixture::claims(now), claim::JWT_ID, json!(OTHER_JTI)),
            claim::AUDIENCE,
            audience,
        );
        assert_eq!(
            reason(f.exchange(&f.assertion(&claims), now).await),
            refusal(grant_assertion::AUDIENCE)
        );
    }
}

#[tokio::test]
async fn assertions_are_exchanged_once_unless_the_provider_allows_replays() {
    let f = Fixture::new().await;
    let now = Timestamp::now();
    let assertion = f.assertion(&Fixture::claims(now));
    assert!(f.exchange(&assertion, now).await.is_ok());
    assert_eq!(
        reason(f.exchange(&assertion, now).await),
        refusal(grant_assertion::REPLAYED)
    );
    let without_id = f.assertion(&json!({
        claim::ISSUER: PROVIDER_ISSUER,
        claim::SUBJECT: SUBJECT,
        claim::AUDIENCE: ISSUER,
        claim::ISSUED_AT: now.unix_seconds(),
        claim::EXPIRES_AT: now.unix_seconds() + ASSERTION_SECONDS,
    }));
    assert_eq!(
        reason(f.exchange(&without_id, now).await),
        refusal(grant_assertion::NO_ID)
    );

    let replayable = Fixture::accepting(AssertionGrantSettings {
        replay: AssertionReplay::Allowed,
        ..AssertionGrantSettings::default()
    })
    .await;
    let assertion = replayable.assertion(&Fixture::claims(now));
    assert!(replayable.exchange(&assertion, now).await.is_ok());
    assert!(replayable.exchange(&assertion, now).await.is_ok());
}

#[tokio::test]
async fn assertions_must_be_signed_with_the_providers_keys() {
    let f = Fixture::new().await;
    let now = Timestamp::now();
    let claims = Fixture::claims(now);
    let forged = signed(&signing_key(&f.realm, KeyAlgorithm::Es256), &claims);
    assert_eq!(
        reason(f.exchange(&forged, now).await),
        refusal(grant_assertion::SIGNATURE)
    );
    let symmetric = signed(&signing_key(&f.realm, KeyAlgorithm::Hs256), &claims);
    assert_eq!(
        reason(f.exchange(&symmetric, now).await),
        refusal(grant_assertion::ALGORITHM)
    );
    assert_eq!(
        reason(f.exchange(NOT_A_JWT, now).await),
        refusal(grant_assertion::MALFORMED)
    );
    let unreachable = f
        .exchange_as(
            &f.client,
            &TokenEndpoint::standard(),
            &f.assertion(&claims),
            None,
            now,
        )
        .await;
    assert_eq!(
        reason(unreachable),
        refusal(grant_assertion::KEYS_UNAVAILABLE)
    );

    let rs256_only = Fixture::accepting(AssertionGrantSettings {
        signature_algorithm: Some(SignatureAlgorithm::Rs256),
        ..AssertionGrantSettings::default()
    })
    .await;
    assert_eq!(
        reason(
            rs256_only
                .exchange(&rs256_only.assertion(&claims), now)
                .await
        ),
        refusal(grant_assertion::ALGORITHM)
    );
}

#[tokio::test]
async fn only_enabled_providers_accepting_assertions_are_trusted() {
    let f = Fixture::new().await;
    let now = Timestamp::now();
    let elsewhere = with(Fixture::claims(now), claim::ISSUER, json!(OTHER_ISSUER));
    assert_eq!(
        reason(f.exchange(&f.assertion(&elsewhere), now).await),
        refusal(grant_assertion::UNKNOWN_ISSUER)
    );
    let assertion = f.assertion(&Fixture::claims(now));
    let disabled = IdentityProvider {
        enabled: false,
        ..f.provider.clone()
    };
    f.change(async |tx| {
        tx.identity_providers().update(disabled).await.unwrap();
    })
    .await;
    assert_eq!(
        reason(f.exchange(&assertion, now).await),
        refusal(grant_assertion::UNKNOWN_ISSUER)
    );
    let refusing = IdentityProvider {
        config: OidcProviderConfig {
            assertion_grants: AssertionGrants::Refused,
            ..f.provider.config.oidc().unwrap().clone()
        }
        .into(),
        ..f.provider.clone()
    };
    f.change(async |tx| {
        tx.identity_providers().update(refusing).await.unwrap();
    })
    .await;
    assert_eq!(
        reason(f.exchange(&assertion, now).await),
        refusal(grant_assertion::UNKNOWN_ISSUER)
    );
}

#[tokio::test]
async fn clients_exchange_assertions_of_their_providers_only() {
    let f = Fixture::new().await;
    let now = Timestamp::now();
    let assertion = f.assertion(&Fixture::claims(now));
    let settings = f.client.oidc().cloned().unwrap();
    let unlisted = f.client.clone().with_oidc(OidcSettings {
        assertion_providers: [].into(),
        ..settings.clone()
    });
    assert_eq!(
        reason(
            f.exchange_as(&unlisted, &f.endpoint(), &assertion, None, now)
                .await
        ),
        refusal(grant_assertion::PROVIDER_NOT_ALLOWED)
    );
    let without_grant = f.client.clone().with_oidc(OidcSettings {
        grant_types: [GrantType::ClientCredentials].into(),
        ..settings
    });
    assert_eq!(
        reason(
            f.exchange_as(&without_grant, &f.endpoint(), &assertion, None, now)
                .await
        ),
        Reason::GrantTypeNotAllowed
    );
    let public = f
        .client
        .clone()
        .with_authentication(ClientAuthentication::None);
    assert_eq!(
        reason(
            f.exchange_as(&public, &f.endpoint(), &assertion, None, now)
                .await
        ),
        Reason::PublicClientGrant
    );
}

#[tokio::test]
async fn subjects_need_an_enabled_linked_user_without_pending_actions() {
    let f = Fixture::new().await;
    let now = Timestamp::now();
    let unlinked = with(
        Fixture::claims(now),
        claim::SUBJECT,
        json!(UNLINKED_SUBJECT),
    );
    assert_eq!(
        reason(f.exchange(&f.assertion(&unlinked), now).await),
        refusal(grant_assertion::UNLINKED_SUBJECT)
    );
    let assertion = f.assertion(&Fixture::claims(now));
    let pending = f
        .user
        .clone()
        .with_required_action(REQUIRED_ACTION.parse().unwrap());
    f.change(async |tx| {
        tx.users().update(pending).await.unwrap();
    })
    .await;
    assert_eq!(
        reason(f.exchange(&assertion, now).await),
        refusal(grant_assertion::ACCOUNT_NOT_SET_UP)
    );
    let disabled = User {
        enabled: false,
        ..f.user.clone()
    };
    f.change(async |tx| {
        tx.users().update(disabled).await.unwrap();
    })
    .await;
    assert_eq!(
        reason(f.exchange(&assertion, now).await),
        Reason::UserInactive
    );
}

#[tokio::test]
async fn tokens_end_with_the_assertion_when_the_provider_says_so() {
    let bounded = Fixture::accepting(AssertionGrantSettings {
        token_expiry: AssertionTokenExpiry::NotAfterAssertion,
        ..AssertionGrantSettings::default()
    })
    .await;
    let now = Timestamp::now();
    let response = bounded
        .exchange(&bounded.assertion(&Fixture::claims(now)), now)
        .await
        .unwrap();
    assert_eq!(response.expires_in, ASSERTION_SECONDS);
    let lifespan = TimeDelta::try_from(bounded.realm.tokens.access_token_lifespan).unwrap();
    assert!(lifespan.whole_seconds() > ASSERTION_SECONDS);

    let f = Fixture::new().await;
    let response = f
        .exchange(&f.assertion(&Fixture::claims(now)), now)
        .await
        .unwrap();
    assert_eq!(response.expires_in, lifespan.whole_seconds());
}

#[tokio::test]
async fn clients_asking_for_consent_need_the_users_consent() {
    let f = Fixture::new().await;
    let now = Timestamp::now();
    let asking = Client {
        consent_required: true,
        ..f.client.clone()
    };
    let assertion = f.assertion(&Fixture::claims(now));
    assert_eq!(
        reason(
            f.exchange_as(&asking, &f.endpoint(), &assertion, None, now)
                .await
        ),
        Reason::AssertionConsentMissing
    );
    let consent = UserConsent {
        scopes: f.client.client_scopes.keys().copied().collect(),
        ..UserConsent::new(f.realm.context(), f.user.id, f.client.id, now)
    };
    f.change(async |tx| {
        tx.user_consents().create(consent).await.unwrap();
    })
    .await;
    assert!(
        f.exchange_as(&asking, &f.endpoint(), &assertion, None, now)
            .await
            .is_ok()
    );
}
