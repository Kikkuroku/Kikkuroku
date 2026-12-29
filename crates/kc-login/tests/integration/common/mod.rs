use std::collections::BTreeSet;

use kc_authn::Form;
use kc_authn::vocabulary::field;
use kc_core::{default_keys, provision_tenant};
use kc_crypto::{KeyRing, PasswordHashing, s256_challenge};
use kc_login::{Browser, Login, LoginService, Navigation, Outcome, Posted};
use kc_model::{
    AuthenticationSessionId, Client, ClientId, Credential, CredentialData, CredentialId, GrantType,
    Locale, OidcSettings, Quotas, Realm, RealmId, Secret, Tenant, TenantId, Timestamp, User,
    UserId,
};
use kc_oidc::authorize::AuthorizationResponse;
use kc_oidc::grant::{GrantContext, TokenEndpoint};
use kc_oidc::vocabulary::{param, pkce, response_type};
use kc_oidc::{
    AccessToken, IdToken, Issuer, KeySource, MapperRegistry, Params, StoredKeys, verify,
};
use kc_storage::Store;
use kc_storage_memory::MemoryStore;
use url::Url;

pub(crate) const ISSUER: &str = "https://idp.example/realms/main";
pub(crate) const REDIRECT_URI: &str = "https://app.example/cb";
pub(crate) const PASSWORD: &str = "correct horse battery staple";
pub(crate) const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
pub(crate) const EMAIL: &str = "jane@example.com";
pub(crate) const FIRST_NAME: &str = "Jane";
pub(crate) const LAST_NAME: &str = "Doe";

/// `user` with the attributes the default user profile requires, where it has none.
pub(crate) fn complete_profile(user: User) -> User {
    let named = User {
        first_name: user
            .first_name
            .clone()
            .or_else(|| Some(FIRST_NAME.to_owned())),
        last_name: user
            .last_name
            .clone()
            .or_else(|| Some(LAST_NAME.to_owned())),
        ..user
    };
    match named.email {
        Some(_) => named,
        None => named.with_email(EMAIL.parse().unwrap(), true),
    }
}

pub(crate) struct Fixture {
    pub(crate) store: MemoryStore,
    pub(crate) tenant: Tenant,
    pub(crate) realm: Realm,
    pub(crate) user: User,
    pub(crate) service: LoginService,
}

/// What the browser keeps between requests.
#[derive(Default, Clone)]
pub(crate) struct Jar {
    pub(crate) binding: Option<Secret>,
    pub(crate) identity: Option<String>,
    pub(crate) restart: Option<String>,
    /// The locale picked on the next request (`kc_locale`).
    pub(crate) locale: Option<Locale>,
}

impl Jar {
    pub(crate) fn absorb(self, login: &Login) -> Self {
        Self {
            binding: login.cookies.binding.clone().or(self.binding),
            identity: login
                .cookies
                .identity
                .as_ref()
                .map(|identity| identity.value.clone())
                .or(self.identity),
            restart: login
                .cookies
                .restart
                .as_ref()
                .map(|restart| restart.value.clone())
                .or(self.restart),
            locale: None,
        }
    }

    /// The browser picking `locale` on its next request.
    pub(crate) fn picking(self, locale: &str) -> Self {
        Self {
            locale: Some(Locale::parse(locale).unwrap()),
            ..self
        }
    }
}

/// The tokens a code was exchanged for.
pub(crate) struct Tokens {
    pub(crate) access: AccessToken,
    pub(crate) id: Option<IdToken>,
    /// The ID token as issued.
    pub(crate) id_token: Option<String>,
}

impl Fixture {
    pub(crate) async fn new() -> Self {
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
        let tx = store.begin(tenant.context()).await.unwrap();
        for (client_id, consent_required) in
            [("spa", false), ("other", false), ("consenting", true)]
        {
            let client = realm.defaults.client_scopes.iter().fold(
                Client {
                    consent_required,
                    ..Client::new(
                        ClientId::generate(),
                        realm.context(),
                        client_id.parse().unwrap(),
                    )
                }
                .with_oidc(OidcSettings {
                    grant_types: [GrantType::AuthorizationCode, GrantType::RefreshToken].into(),
                    redirect_uris: BTreeSet::from([Url::parse(REDIRECT_URI).unwrap()]),
                    ..OidcSettings::default()
                }),
                |client, (id, binding)| client.with_scope(*id, *binding),
            );
            tx.clients().create(client).await.unwrap();
        }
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
        Self {
            store,
            tenant,
            realm,
            user,
            service: LoginService::new(
                kc_authn::FlowEngine::new(kc_authn::builtin::built_in()),
                kc_authn::RequiredActions::built_in(),
            ),
        }
    }

    /// Lets the realm store login events.
    pub(crate) async fn store_login_events(&self) {
        let tx = self.store.begin(self.tenant.context()).await.unwrap();
        let realm = tx
            .realms()
            .get(self.realm.context())
            .await
            .unwrap()
            .unwrap();
        tx.realms()
            .update(Realm {
                events: kc_model::realm::EventSettings {
                    login_events: Some(kc_model::realm::LoginEventStorage::default()),
                    ..realm.events.clone()
                },
                ..realm
            })
            .await
            .unwrap();
        tx.commit().await.unwrap();
    }

    pub(crate) async fn login_events(&self) -> Vec<kc_model::LoginEvent> {
        let tx = self.store.begin(self.tenant.context()).await.unwrap();
        let events = tx
            .events()
            .login_events(
                self.realm.context(),
                &kc_storage::LoginEventQuery::default(),
                kc_storage::Page::ALL,
            )
            .await
            .unwrap();
        tx.rollback().await.unwrap();
        events
    }

    pub(crate) async fn keys(&self) -> std::sync::Arc<KeyRing> {
        let tx = self.store.begin(self.tenant.context()).await.unwrap();
        let keys = StoredKeys
            .key_ring(tx.as_ref(), self.realm.context())
            .await
            .unwrap();
        tx.rollback().await.unwrap();
        keys
    }

    pub(crate) async fn with_browser<T>(
        &self,
        jar: &Jar,
        run: impl AsyncFnOnce(Browser<'_>) -> T,
    ) -> T {
        let tx = self.store.begin(self.tenant.context()).await.unwrap();
        let keys = self.keys().await;
        let realm = tx
            .realms()
            .get(self.realm.context())
            .await
            .unwrap()
            .unwrap();
        let result = run(Browser {
            tx: tx.as_ref(),
            realm: &realm,
            issuer: Issuer {
                url: ISSUER,
                keys: &keys,
                now: Timestamp::now(),
            },
            ip_address: None,
            user_agent: None,
            binding: jar.binding.as_ref(),
            identity: jar.identity.as_deref(),
            restart: jar.restart.as_deref(),
            locale: jar.locale.as_ref(),
            client_certificate: None,
            quotas: &Quotas::default(),
            navigation: Navigation::default(),
            compensations: &kc_authn::Compensations::default(),
        })
        .await;
        tx.commit().await.unwrap();
        result
    }

    pub(crate) async fn authorize(
        &self,
        jar: &Jar,
        client_id: &str,
        extra: &[(&str, &str)],
    ) -> Login {
        let challenge = s256_challenge(VERIFIER);
        let params = Params::parse(
            [
                (param::CLIENT_ID, client_id),
                (param::RESPONSE_TYPE, response_type::CODE),
                (param::REDIRECT_URI, REDIRECT_URI),
                (param::SCOPE, "openid"),
                (param::STATE, "st"),
                (param::CODE_CHALLENGE, &challenge),
                (param::CODE_CHALLENGE_METHOD, pkce::S256),
            ]
            .into_iter()
            .filter(|(name, _)| extra.iter().all(|(given, _)| given != name))
            .chain(extra.iter().copied())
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

    pub(crate) async fn answer(&self, jar: &Jar, login: &Login, password: &str) -> Login {
        let form = Form::new([
            (field::USERNAME.to_owned(), "jane".to_owned()),
            (field::PASSWORD.to_owned(), password.to_owned()),
        ]);
        self.submit(jar, login, form).await
    }

    /// Posts `form` from the page `login` shows, as its forms do.
    pub(crate) async fn submit(&self, jar: &Jar, login: &Login, form: Form) -> Login {
        let Outcome::Page {
            session,
            step,
            token,
            ..
        } = &login.outcome
        else {
            panic!("a page was expected, got {:?}", login.outcome)
        };
        let posted = Posted {
            step: *step,
            token: token.clone(),
        };
        self.post(jar, *session, &posted, form).await
    }

    pub(crate) async fn post(
        &self,
        jar: &Jar,
        session: AuthenticationSessionId,
        posted: &Posted,
        form: Form,
    ) -> Login {
        self.with_browser(jar, async |browser| {
            Box::pin(self.service.answer_page(browser, session, posted, form))
                .await
                .unwrap()
        })
        .await
    }

    pub(crate) async fn exchange(&self, client_id: &str, code: &str) -> AccessToken {
        self.tokens(client_id, code).await.access
    }

    pub(crate) async fn tokens(&self, client_id: &str, code: &str) -> Tokens {
        let tx = self.store.begin(self.tenant.context()).await.unwrap();
        let realm = tx
            .realms()
            .get(self.realm.context())
            .await
            .unwrap()
            .unwrap();
        let client = tx
            .clients()
            .get_by_client_id(realm.context(), &client_id.parse().unwrap())
            .await
            .unwrap()
            .unwrap();
        let keys = self.keys().await;
        let registry = MapperRegistry::default();
        let params = Params::parse(
            [
                (param::GRANT_TYPE, GrantType::AuthorizationCode.as_str()),
                (param::CODE, code),
                (param::REDIRECT_URI, REDIRECT_URI),
                (param::CODE_VERIFIER, VERIFIER),
            ]
            .map(|(name, value)| (name.to_owned(), value.to_owned())),
        )
        .unwrap();
        let response = TokenEndpoint::standard()
            .exchange(
                &GrantContext {
                    tx: tx.as_ref(),
                    realm: &realm,
                    client: &client,
                    issuer: Issuer {
                        url: ISSUER,
                        keys: &keys,
                        now: Timestamp::now(),
                    },
                    registry: &registry,
                    dpop: None,
                    certificate: None,
                    accounts: &kc_oidc::grant::UNCHECKED,
                },
                &params,
            )
            .await
            .unwrap();
        tx.commit().await.unwrap();
        Tokens {
            access: verify(&response.access_token, &keys).unwrap(),
            id: response
                .id_token
                .as_deref()
                .map(|token| verify(token, &keys).unwrap()),
            id_token: response.id_token.clone(),
        }
    }
}

/// The value of `name` in the redirect's query.
pub(crate) fn query_value(login: &Login, name: &str) -> Option<String> {
    match &login.outcome {
        Outcome::Respond(AuthorizationResponse::Redirect(url)) => url
            .query_pairs()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.into_owned()),
        other => panic!("a redirect was expected, got {other:?}"),
    }
}

/// Posts `form` from the page `login` shows, with the page's token, as its forms do.
pub(crate) async fn post_page(
    service: &LoginService,
    browser: Browser<'_>,
    login: &Login,
    form: Form,
) -> Login {
    let Outcome::Page {
        session,
        step,
        token,
        ..
    } = &login.outcome
    else {
        panic!("a page was expected, got {:?}", login.outcome)
    };
    let posted = Posted {
        step: *step,
        token: token.clone(),
    };
    Box::pin(service.answer_page(browser, *session, &posted, form))
        .await
        .unwrap()
}

/// Posts `form` from the page `session` is at, loading the page first as a browser would.
pub(crate) async fn post_current(
    service: &LoginService,
    browser: Browser<'_>,
    session: AuthenticationSessionId,
    form: Form,
) -> Login {
    let shown = Box::pin(service.current(browser, session)).await.unwrap();
    match shown.outcome {
        Outcome::Page { .. } => post_page(service, browser, &shown, form).await,
        _ => shown,
    }
}
