use std::collections::BTreeSet;
use std::sync::Arc;

use chrono::Utc;
use kc_authn::vocabulary::field;
use kc_authn::{Form, Message, Page};
use kc_broker::testkit::{FakeClientCheck, FakeIdp};
use kc_broker::{Broker, Connectors, OidcConnector, endpoint_url};
use kc_core::{default_keys, provision_tenant};
use kc_crypto::{KeyRing, PasswordHashing, s256_challenge};
use kc_login::{Browser, Login, LoginService, Outcome};
use kc_model::{
    Alias, BrokerSession, Client, ClientId, Credential, CredentialData, CredentialId, GrantType,
    IdentityProvider, IdentityProviderId, OidcProviderConfig, OidcSettings,
    ProviderClientAuthentication, Realm, RealmId, Secret, Tenant, TenantId, User, UserId,
};
use kc_oidc::authorize::AuthorizationResponse;
use kc_oidc::vocabulary::{param, pkce, response_type};
use kc_oidc::{Issuer, KeySource, Params, StoredKeys};
use kc_storage::Store;
use kc_storage_memory::MemoryStore;
use serde_json::{Value, json};
use url::Url;

const ISSUER: &str = "https://auth.example/realms/main";
const UPSTREAM: &str = "https://upstream.example";
const ALIAS: &str = "corp";
const CLIENT_ID: &str = "main-realm";
const CLIENT_SECRET: &str = "upstream-secret";
const REDIRECT_URI: &str = "https://app.example/cb";
const PASSWORD: &str = "correct horse battery staple";
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";

struct Fixture {
    store: MemoryStore,
    tenant: Tenant,
    realm: Realm,
    idp: FakeIdp,
    service: LoginService,
}

#[derive(Default, Clone)]
struct Jar {
    binding: Option<Secret>,
    identity: Option<String>,
}

impl Jar {
    fn absorb(self, login: &Login) -> Self {
        Self {
            binding: login.cookies.binding.clone().or(self.binding),
            identity: login
                .cookies
                .identity
                .as_ref()
                .map(|identity| identity.value.clone())
                .or(self.identity),
        }
    }
}

fn upstream_user(claims: Value) -> FakeIdp {
    FakeIdp::new(
        UPSTREAM,
        CLIENT_ID,
        FakeClientCheck::Secret(Secret::new(CLIENT_SECRET)),
    )
    .with_user(claims)
}

impl Fixture {
    async fn new(idp: FakeIdp) -> Self {
        let store = MemoryStore::new();
        let now = Utc::now();
        let tenant = Tenant::new(TenantId::generate(), "acme".parse().unwrap(), now);
        let realm_id = RealmId::generate();
        let keys = default_keys(tenant.context().realm(realm_id), now)
            .await
            .unwrap();
        let (tenant, realm) =
            provision_tenant(&store, tenant, realm_id, "main".parse().unwrap(), keys)
                .await
                .unwrap();
        let tx = store.begin(tenant.context()).await.unwrap();
        let client = realm.defaults.client_scopes.iter().fold(
            Client::new(
                ClientId::generate(),
                realm.context(),
                "spa".parse().unwrap(),
            )
            .with_oidc(OidcSettings {
                grant_types: [GrantType::AuthorizationCode].into(),
                redirect_uris: BTreeSet::from([Url::parse(REDIRECT_URI).unwrap()]),
                ..OidcSettings::default()
            }),
            |client, (id, binding)| client.with_scope(*id, *binding),
        );
        tx.clients().create(client).await.unwrap();
        tx.identity_providers()
            .create(IdentityProvider::new(
                IdentityProviderId::generate(),
                realm.context(),
                ALIAS.parse().unwrap(),
                OidcProviderConfig::new(
                    UPSTREAM,
                    CLIENT_ID.parse().unwrap(),
                    ProviderClientAuthentication::ClientSecretPost {
                        secret: Secret::new(CLIENT_SECRET),
                    },
                )
                .into(),
            ))
            .await
            .unwrap();
        tx.commit().await.unwrap();
        let broker = Broker::new(Connectors::new(Arc::new(OidcConnector::new(
            Arc::new(idp.http()),
            Arc::new(idp.jwks()),
        ))));
        Self {
            store,
            tenant,
            realm,
            idp,
            service: LoginService::new(
                kc_authn::FlowEngine::new(kc_authn::builtin::built_in()),
                kc_authn::RequiredActions::built_in(),
            )
            .with_broker(broker),
        }
    }

    async fn local_user(&self, username: &str, email: &str) -> User {
        let tx = self.store.begin(self.tenant.context()).await.unwrap();
        let now = Utc::now();
        let user = tx
            .users()
            .create(
                User::new(
                    UserId::generate(),
                    self.realm.context(),
                    username.parse().unwrap(),
                    now,
                )
                .with_email(email.parse().unwrap(), false),
            )
            .await
            .unwrap();
        tx.credentials()
            .create(Credential::new(
                CredentialId::generate(),
                self.realm.context(),
                user.id,
                CredentialData::Password(PasswordHashing::default().hash(PASSWORD).unwrap()),
                now,
            ))
            .await
            .unwrap();
        tx.commit().await.unwrap();
        user
    }

    async fn keys(&self) -> Arc<KeyRing> {
        let tx = self.store.begin(self.tenant.context()).await.unwrap();
        let keys = StoredKeys
            .key_ring(tx.as_ref(), self.realm.context())
            .await
            .unwrap();
        tx.rollback().await.unwrap();
        keys
    }

    async fn with_browser<T>(&self, jar: &Jar, run: impl AsyncFnOnce(Browser<'_>) -> T) -> T {
        let tx = self.store.begin(self.tenant.context()).await.unwrap();
        let keys = self.keys().await;
        let result = run(Browser {
            tx: tx.as_ref(),
            realm: &self.realm,
            issuer: Issuer {
                url: ISSUER,
                keys: &keys,
                now: Utc::now(),
            },
            ip_address: None,
            binding: jar.binding.as_ref(),
            identity: jar.identity.as_deref(),
            restart: None,
        })
        .await;
        tx.commit().await.unwrap();
        result
    }

    /// An authorization request naming the provider with `kc_idp_hint`.
    async fn authorize(&self, jar: &Jar) -> Login {
        let challenge = s256_challenge(VERIFIER);
        let params = Params::parse(
            [
                (param::CLIENT_ID, "spa"),
                (param::RESPONSE_TYPE, response_type::CODE),
                (param::REDIRECT_URI, REDIRECT_URI),
                (param::SCOPE, "openid"),
                (param::CODE_CHALLENGE, &challenge),
                (param::CODE_CHALLENGE_METHOD, pkce::S256),
                (param::IDP_HINT, ALIAS),
            ]
            .map(|(name, value)| (name.to_owned(), value.to_owned())),
        )
        .unwrap();
        self.with_browser(jar, async |browser| {
            Box::pin(self.service.authorize(browser, &params))
                .await
                .unwrap()
        })
        .await
    }

    async fn callback(&self, jar: &Jar, answer: &Url) -> Login {
        let params = Params::parse(answer.query_pairs().into_owned()).unwrap();
        let alias: Alias = ALIAS.parse().unwrap();
        self.with_browser(jar, async |browser| {
            Box::pin(self.service.broker_endpoint(browser, &alias, &params))
                .await
                .unwrap()
        })
        .await
    }

    /// Starts a login and signs `subject` in at the provider: the browser's cookies and the
    /// provider's answer.
    async fn at_provider(&self, subject: &str) -> (Jar, Url) {
        let started = self.authorize(&Jar::default()).await;
        let Outcome::Redirect(location) = &started.outcome else {
            panic!(
                "a redirect to the provider expected, got {:?}",
                started.outcome
            )
        };
        assert!(location.as_str().starts_with(UPSTREAM));
        let answer = self.idp.sign_in(location, subject).await;
        (Jar::default().absorb(&started), answer)
    }

    async fn sessions_of(&self, user: UserId) -> Vec<Option<BrokerSession>> {
        let tx = self.store.begin(self.tenant.context()).await.unwrap();
        let sessions = tx
            .user_sessions()
            .list_for_user(self.realm.context(), user, Utc::now())
            .await
            .unwrap();
        tx.rollback().await.unwrap();
        sessions.into_iter().map(|session| session.broker).collect()
    }

    async fn linked_user(&self, subject: &str) -> Option<UserId> {
        let tx = self.store.begin(self.tenant.context()).await.unwrap();
        let link = tx
            .federated_identities()
            .get_by_subject(self.realm.context(), &ALIAS.parse().unwrap(), subject)
            .await
            .unwrap();
        tx.rollback().await.unwrap();
        link.map(|link| link.user_id)
    }
}

fn code(login: &Login) -> Option<String> {
    match &login.outcome {
        Outcome::Respond(AuthorizationResponse::Redirect(url)) => url
            .query_pairs()
            .find(|(name, _)| name == param::CODE)
            .map(|(_, value)| value.into_owned()),
        _ => None,
    }
}

#[tokio::test]
async fn a_new_user_signs_in_through_the_provider() {
    let f = Fixture::new(upstream_user(json!({
        "sub": "u-1",
        "preferred_username": "max",
        "email": "max@corp.example",
        "email_verified": true,
    })))
    .await;
    let (jar, answer) = f.at_provider("u-1").await;
    let done = f.callback(&jar, &answer).await;
    assert!(
        code(&done).is_some(),
        "a code expected, got {:?}",
        done.outcome
    );
    assert!(done.cookies.identity.is_some());
    let user = f.linked_user("u-1").await.unwrap();
    assert_eq!(
        f.sessions_of(user).await,
        [Some(BrokerSession {
            identity_provider: ALIAS.parse().unwrap(),
            session_id: Some("sid-u-1".to_owned()),
            subject: "u-1".to_owned(),
        })]
    );
}

#[tokio::test]
async fn existing_accounts_confirm_the_link_with_their_password() {
    let f = Fixture::new(upstream_user(json!({
        "sub": "u-2",
        "preferred_username": "jane",
        "email": "jane@corp.example",
        "email_verified": true,
    })))
    .await;
    let jane = f.local_user("jane", "jane@corp.example").await;
    let (jar, answer) = f.at_provider("u-2").await;
    let confirm = f.callback(&jar, &answer).await;
    let Outcome::Page {
        page: Page::Password { username, .. },
        session,
    } = &confirm.outcome
    else {
        panic!("the password page expected, got {:?}", confirm.outcome)
    };
    assert_eq!(username, "jane");
    assert_eq!(f.linked_user("u-2").await, None);

    let wrong = f
        .with_browser(&jar, async |browser| {
            f.service
                .answer(
                    browser,
                    *session,
                    Form::new([(field::PASSWORD.to_owned(), "nope".to_owned())]),
                )
                .await
                .unwrap()
        })
        .await;
    assert!(matches!(
        wrong.outcome,
        Outcome::Page {
            page: Page::Password {
                message: Some(Message::InvalidCredentials),
                ..
            },
            ..
        }
    ));
    let done = f
        .with_browser(&jar, async |browser| {
            f.service
                .answer(
                    browser,
                    *session,
                    Form::new([(field::PASSWORD.to_owned(), PASSWORD.to_owned())]),
                )
                .await
                .unwrap()
        })
        .await;
    assert!(
        code(&done).is_some(),
        "a code expected, got {:?}",
        done.outcome
    );
    assert_eq!(f.linked_user("u-2").await, Some(jane.id));
    assert!(f.sessions_of(jane.id).await[0].is_some());
}

#[tokio::test]
async fn answers_from_other_browsers_or_refusals_do_not_sign_in() {
    let f = Fixture::new(upstream_user(json!({ "sub": "u-3" }))).await;
    let (jar, answer) = f.at_provider("u-3").await;
    let elsewhere = f.callback(&Jar::default(), &answer).await;
    assert_eq!(elsewhere.outcome, Outcome::Error(Message::SessionExpired));

    let (jar_denied, _) = f.at_provider("u-3").await;
    let (_, mine) = f.at_provider("u-3").await;
    let replayed = f.callback(&jar_denied, &mine).await;
    assert_eq!(replayed.outcome, Outcome::Error(Message::SessionExpired));

    let done = f.callback(&jar, &answer).await;
    assert!(code(&done).is_some());
    let replay = f.callback(&jar, &answer).await;
    assert_eq!(replay.outcome, Outcome::Error(Message::SessionExpired));
}

#[tokio::test]
async fn provider_errors_show_a_page() {
    let f = Fixture::new(upstream_user(json!({ "sub": "u-4" }))).await;
    let (jar, answer) = f.at_provider("u-4").await;
    let state = answer
        .query_pairs()
        .find(|(name, _)| name == param::STATE)
        .map(|(_, value)| value.into_owned())
        .unwrap();
    let endpoint = endpoint_url(ISSUER, &ALIAS.parse().unwrap()).unwrap();
    let denied = Url::parse_with_params(
        endpoint.as_str(),
        [(param::ERROR, "access_denied"), (param::STATE, &state)],
    )
    .unwrap();
    let shown = f.callback(&jar, &denied).await;
    assert_eq!(
        shown.outcome,
        Outcome::Error(Message::IdentityProviderFailed)
    );
}
