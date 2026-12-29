use std::collections::BTreeSet;
use std::sync::Arc;

use kc_core::{default_keys, provision_tenant};
use kc_crypto::x509::CertificateThumbprint;
use kc_crypto::{KeyRing, hash_secret, s256_challenge};
use kc_model::realm::RefreshTokenPolicy;
use kc_model::vocabulary::separator::SPACE_DELIMITED;
use kc_model::vocabulary::{claim, scope};
use kc_model::{
    AccessTokenProfile, Client, ClientAuthentication, ClientId, ClientSecret, ClientSession,
    GrantType, Impersonation, OidcSettings, Realm, RealmId, RedirectUriSource, Role, RoleId,
    ScopeBinding, SessionKind, StoredSecret, Tenant, TenantId, TimeDelta, Timestamp, User, UserId,
    UserOrigin, UserSession, UserSessionId,
};
use kc_oidc::client_auth::{AuthContext, ClientCredentials, NoRemoteJwks, authenticate_client};
use kc_oidc::dpop::DpopKey;
use kc_oidc::grant::{AccountStatus, AuthorizationCode, GrantContext, TokenEndpoint, Unchecked};
use kc_oidc::vocabulary::{dpop, param};
use kc_oidc::{
    AccessToken, IdToken, KeySource, MapperRegistry, OAuthError, OAuthResult, Params, Reason,
    RefreshToken, StoredKeys, TokenResponse, TokenUse, verify,
};
use kc_storage::Store;
use kc_storage_memory::MemoryStore;
use serde_json::{Value, json};
use url::Url;

pub(super) const ISSUER: &str = "https://idp.example/realms/main";
pub(super) const REDIRECT_URI: &str = "https://app.example/callback";
pub(super) const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
pub(super) const SECRET: &str = "backend-secret";

pub(super) struct Fixture {
    pub(super) store: MemoryStore,
    pub(super) tenant: Tenant,
    pub(super) realm: Realm,
    /// Asked about users before they get tokens.
    pub(super) accounts: Arc<dyn AccountStatus>,
}

impl Fixture {
    pub(super) async fn new() -> Self {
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
            store,
            tenant,
            realm,
            accounts: Arc::new(Unchecked),
        }
    }

    pub(super) async fn update_realm(&self, change: impl FnOnce(Realm) -> Realm) {
        let tx = self.store.begin(self.tenant.context()).await.unwrap();
        let realm = tx
            .realms()
            .get(self.realm.context())
            .await
            .unwrap()
            .unwrap();
        tx.realms().update(change(realm)).await.unwrap();
        tx.commit().await.unwrap();
    }

    pub(super) fn client(
        &self,
        client_id: &str,
        grants: impl IntoIterator<Item = GrantType>,
    ) -> Client {
        let settings = OidcSettings {
            grant_types: grants.into_iter().collect(),
            redirect_uris: BTreeSet::from([Url::parse(REDIRECT_URI).unwrap()]),
            ..OidcSettings::default()
        };
        let client = Client::new(
            ClientId::generate(),
            self.realm.context(),
            client_id.parse().unwrap(),
        )
        .with_oidc(settings);
        self.realm
            .defaults
            .client_scopes
            .iter()
            .fold(client, |client, (id, binding)| {
                client.with_scope(*id, *binding)
            })
    }

    pub(super) async fn create<T>(
        &self,
        f: impl AsyncFnOnce(&dyn kc_storage::TenantTransaction) -> T,
    ) -> T {
        let tx = self.store.begin(self.tenant.context()).await.unwrap();
        let created = f(tx.as_ref()).await;
        tx.commit().await.unwrap();
        created
    }

    pub(super) async fn keys(&self) -> Arc<KeyRing> {
        let tx = self.store.begin(self.tenant.context()).await.unwrap();
        let ring = StoredKeys
            .key_ring(tx.as_ref(), self.realm.context())
            .await
            .unwrap();
        tx.rollback().await.unwrap();
        ring
    }

    /// Whether `token` is an active access token at `now`.
    pub(super) async fn active(&self, token: &str, now: Timestamp) -> bool {
        let tx = self.store.begin(self.tenant.context()).await.unwrap();
        let keys = StoredKeys
            .key_ring(tx.as_ref(), self.realm.context())
            .await
            .unwrap();
        let registry = MapperRegistry::default();
        let ctx = kc_oidc::endpoint::EndpointContext {
            tx: tx.as_ref(),
            realm: &self.realm,
            issuer: kc_oidc::Issuer {
                url: ISSUER,
                keys: &keys,
                now,
            },
            registry: &registry,
        };
        kc_oidc::endpoint::active_access_token(&ctx, token)
            .await
            .is_ok()
    }

    pub(super) async fn token(
        &self,
        client: &Client,
        params: &[(&str, &str)],
        now: Timestamp,
    ) -> OAuthResult<TokenResponse> {
        self.bound_token(client, params, None, now).await
    }

    /// A token request whose DPoP proof showed the client holds the key of `dpop`.
    pub(super) async fn bound_token(
        &self,
        client: &Client,
        params: &[(&str, &str)],
        dpop: Option<&DpopKey>,
        now: Timestamp,
    ) -> OAuthResult<TokenResponse> {
        self.presenting(client, params, dpop, None, now).await
    }

    /// A token request proving `dpop` and presenting the TLS client certificate
    /// `certificate`.
    /// Runs `f` as a request of `client` proving `dpop`, committing when it succeeds.
    pub(super) async fn requesting<T>(
        &self,
        client: &Client,
        dpop: Option<&DpopKey>,
        now: Timestamp,
        f: impl AsyncFnOnce(&GrantContext<'_>) -> OAuthResult<T>,
    ) -> OAuthResult<T> {
        let tx = self.store.begin(self.tenant.context()).await.unwrap();
        let realm = tx
            .realms()
            .get(self.realm.context())
            .await
            .unwrap()
            .unwrap();
        let keys = StoredKeys
            .key_ring(tx.as_ref(), realm.context())
            .await
            .unwrap();
        let registry = MapperRegistry::default();
        let ctx = GrantContext {
            tx: tx.as_ref(),
            realm: &realm,
            client,
            issuer: kc_oidc::Issuer {
                url: ISSUER,
                keys: &keys,
                now,
            },
            registry: &registry,
            dpop,
            certificate: None,
            accounts: self.accounts.as_ref(),
        };
        let result = f(&ctx).await;
        if result
            .as_ref()
            .map_or_else(OAuthError::keeps_writes, |_| true)
        {
            tx.commit().await.unwrap();
        } else {
            tx.rollback().await.unwrap();
        }
        result
    }

    async fn presenting(
        &self,
        client: &Client,
        params: &[(&str, &str)],
        dpop: Option<&DpopKey>,
        certificate: Option<&CertificateThumbprint>,
        now: Timestamp,
    ) -> OAuthResult<TokenResponse> {
        let tx = self.store.begin(self.tenant.context()).await.unwrap();
        let realm = tx
            .realms()
            .get(self.realm.context())
            .await
            .unwrap()
            .unwrap();
        let keys = StoredKeys
            .key_ring(tx.as_ref(), realm.context())
            .await
            .unwrap();
        let registry = MapperRegistry::default();
        let ctx = GrantContext {
            tx: tx.as_ref(),
            realm: &realm,
            client,
            issuer: kc_oidc::Issuer {
                url: ISSUER,
                keys: &keys,
                now,
            },
            registry: &registry,
            dpop,
            certificate,
            accounts: self.accounts.as_ref(),
        };
        let params = Params::parse(
            params
                .iter()
                .map(|(name, value)| ((*name).to_owned(), (*value).to_owned())),
        )?;
        let response = TokenEndpoint::standard().exchange(&ctx, &params).await;
        if response
            .as_ref()
            .map_or_else(OAuthError::keeps_writes, |_| true)
        {
            tx.commit().await.unwrap();
        } else {
            tx.rollback().await.unwrap();
        }
        response
    }
}

impl Fixture {
    pub(super) async fn refresh(
        &self,
        client: &Client,
        token: &str,
        at: Timestamp,
    ) -> OAuthResult<TokenResponse> {
        let params = [
            (param::GRANT_TYPE, GrantType::RefreshToken.as_str()),
            (param::REFRESH_TOKEN, token),
        ];
        self.token(client, &params, at).await
    }
}

pub(super) fn reason<T: std::fmt::Debug>(result: OAuthResult<T>) -> Reason {
    result.unwrap_err().reason().clone()
}

pub(super) async fn backend(f: &Fixture, now: Timestamp) -> (Client, User) {
    let client = f
        .client("backend", [GrantType::ClientCredentials])
        .with_full_scope()
        .with_authentication(ClientAuthentication::ClientSecret(ClientSecret::new(
            StoredSecret {
                hash: hash_secret(SECRET),
                expires_at: None,
            },
        )));
    let reader = Role::realm_role(
        RoleId::generate(),
        f.realm.context(),
        "reader".parse().unwrap(),
    );
    f.create(async |tx| {
        let client = tx.clients().create(client.clone()).await.unwrap();
        tx.roles().create(reader.clone()).await.unwrap();
        let account = tx
            .users()
            .create(
                User::new(
                    UserId::generate(),
                    f.realm.context(),
                    "service-account-backend".parse().unwrap(),
                    now,
                )
                .with_origin(UserOrigin::ServiceAccount(client.id)),
            )
            .await
            .unwrap();
        tx.users()
            .grant_role(f.realm.context(), account.id, reader.id)
            .await
            .unwrap();
        (client, account)
    })
    .await
}

async fn authenticate(f: &Fixture, secret: &str, now: Timestamp) -> OAuthResult<Client> {
    let tx = f.store.begin(f.tenant.context()).await.unwrap();
    let posted = Params::parse([
        (param::CLIENT_ID.to_owned(), "backend".to_owned()),
        (param::CLIENT_SECRET.to_owned(), secret.to_owned()),
    ])?;
    let ctx = AuthContext {
        tx: tx.as_ref(),
        realm: f.realm.context(),
        audiences: &[ISSUER],
        jwks: &NoRemoteJwks,
        now,
        certificate: None,
        trust: None,
    };
    let client = authenticate_client(&ClientCredentials::extract(None, &posted)?, &ctx).await;
    tx.rollback().await.unwrap();
    client
}

#[tokio::test]
async fn client_secrets_are_verified() {
    let f = Fixture::new().await;
    let now = Timestamp::now();
    let (client, _) = backend(&f, now).await;
    assert_eq!(authenticate(&f, SECRET, now).await.unwrap().id, client.id);
    assert_eq!(
        reason(authenticate(&f, "nope", now).await),
        Reason::InvalidClientCredentials
    );
}

#[tokio::test]
async fn client_credentials_issue_an_access_token_for_the_service_account() {
    let f = Fixture::new().await;
    let now = Timestamp::now();
    let (client, account) = backend(&f, now).await;
    let response = f
        .token(
            &client,
            &[
                (param::GRANT_TYPE, GrantType::ClientCredentials.as_str()),
                (param::SCOPE, scope::PHONE),
            ],
            now,
        )
        .await
        .unwrap();
    assert_eq!(response.refresh_token, None);
    assert_eq!(response.id_token, None);
    let token: AccessToken = verify(&response.access_token, f.keys().await.as_ref()).unwrap();
    assert_eq!(token.iss, ISSUER);
    assert_eq!(token.client_id, "backend");
    assert_eq!(token.sid, None);
    assert_eq!(
        token.claims[claim::SUBJECT],
        Value::String(account.id.to_string())
    );
    assert_eq!(token.scope, "email phone profile");
    let roles = token.claims["realm_access"]["roles"].as_array().unwrap();
    assert!(roles.contains(&json!("reader")));
    assert!(roles.contains(&json!("offline_access")));
    assert_eq!((token.azp, token.typ), (None, None));

    let compatible = client.clone().with_oidc(OidcSettings {
        access_token_profile: AccessTokenProfile::KeycloakCompatible,
        ..client.oidc().cloned().unwrap()
    });
    let response = f
        .token(
            &compatible,
            &[(param::GRANT_TYPE, GrantType::ClientCredentials.as_str())],
            now,
        )
        .await
        .unwrap();
    let token: AccessToken = verify(&response.access_token, f.keys().await.as_ref()).unwrap();
    assert_eq!(token.azp, Some(compatible.client_id.clone()));
    assert_eq!(token.typ, Some(TokenUse::Bearer));
    let payload = response.access_token.split('.').nth(1).unwrap();
    let wire: Value = serde_json::from_slice(
        &data_encoding::BASE64URL_NOPAD
            .decode(payload.as_bytes())
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        (&wire["azp"], &wire["typ"]),
        (&json!("backend"), &json!("Bearer"))
    );
}

#[tokio::test]
async fn client_credentials_reject_unknown_scopes_and_foreign_grants() {
    let f = Fixture::new().await;
    let now = Timestamp::now();
    let (client, _) = backend(&f, now).await;
    let request = |grant: GrantType, scope: &'static str| {
        [(param::GRANT_TYPE, grant.as_str()), (param::SCOPE, scope)]
    };
    assert_eq!(
        reason(
            f.token(
                &client,
                &request(GrantType::ClientCredentials, "unknown"),
                now
            )
            .await
        ),
        Reason::UnknownScopes(vec!["unknown".to_owned()])
    );
    assert_eq!(
        reason(
            f.token(
                &client,
                &request(GrantType::RefreshToken, scope::PHONE),
                now
            )
            .await
        ),
        Reason::GrantTypeNotAllowed
    );
}

/// The resource owner password credentials grant (RFC 9700, 2.4) and the implicit grant's
/// `token` are no grant types at all.
#[tokio::test]
async fn unknown_grants_are_unsupported() {
    let f = Fixture::new().await;
    let now = Timestamp::now();
    let (client, _) = backend(&f, now).await;
    for grant in ["password", "token", "urn:example:made-up"] {
        let request = [
            (param::GRANT_TYPE, grant),
            ("username", "jane"),
            ("password", "secret"),
        ];
        assert_eq!(
            reason(f.token(&client, &request, now).await),
            Reason::UnsupportedGrantType,
            "{grant}"
        );
    }
}

pub(super) struct Login {
    pub(super) client: Client,
    pub(super) user: User,
    pub(super) session: UserSession,
}

pub(super) async fn login(f: &Fixture, now: Timestamp, extra_scopes: &[&str]) -> Login {
    let client = f.client(
        "spa",
        [GrantType::AuthorizationCode, GrantType::RefreshToken],
    );
    f.create(async |tx| {
        let ctx = f.realm.context();
        let client = tx.clients().create(client.clone()).await.unwrap();
        let user = tx
            .users()
            .create(
                User::new(UserId::generate(), ctx, "jane".parse().unwrap(), now)
                    .with_email("jane@example.com".parse().unwrap(), true)
                    .with_name("Jane", "Doe"),
            )
            .await
            .unwrap();
        let session = tx
            .user_sessions()
            .create(UserSession::new(
                UserSessionId::generate(),
                ctx,
                user.id,
                SessionKind::Online,
                now,
                now + TimeDelta::minutes(30),
            ))
            .await
            .unwrap();
        let scopes = tx.client_scopes().list(ctx).await.unwrap();
        let granted = scopes
            .iter()
            .filter(|scope| {
                client.client_scopes.get(&scope.id) == Some(&ScopeBinding::Default)
                    || extra_scopes.contains(&scope.name.as_str())
            })
            .map(|scope| scope.id)
            .collect();
        tx.client_sessions()
            .put(ClientSession {
                scopes: granted,
                ..ClientSession::new(&session, client.id, now, now + TimeDelta::minutes(30))
            })
            .await
            .unwrap();
        Login {
            client,
            user,
            session,
        }
    })
    .await
}

pub(super) async fn issue_code(f: &Fixture, login: &Login, now: Timestamp) -> String {
    store_code(f, code_for(login), now).await
}

/// A code the token request has to prove the DPoP key `dpop_jkt` for.
async fn issue_bound_code(
    f: &Fixture,
    login: &Login,
    dpop_jkt: Option<&str>,
    now: Timestamp,
) -> String {
    let code = AuthorizationCode {
        dpop_jkt: dpop_jkt.map(str::to_owned),
        ..code_for(login)
    };
    store_code(f, code, now).await
}

/// What a code from `login` stands for.
pub(super) fn code_for(login: &Login) -> AuthorizationCode {
    AuthorizationCode {
        client_id: login.client.id,
        user_session_id: login.session.id,
        redirect_uri: Url::parse(REDIRECT_URI).unwrap(),
        redirect_uri_source: RedirectUriSource::Requested,
        openid: true,
        nonce: Some("n-0S6_WzA2Mj".to_owned()),
        code_challenge: Some(s256_challenge(VERIFIER)),
        acr: Some("1".to_owned()),
        dpop_jkt: None,
        resources: BTreeSet::new(),
        scopes: None,
    }
}

pub(super) async fn store_code(f: &Fixture, code: AuthorizationCode, now: Timestamp) -> String {
    f.create(async |tx| {
        code.store(tx, f.realm.context(), now + TimeDelta::minutes(1), now)
            .await
            .unwrap()
            .expose()
            .to_owned()
    })
    .await
}

pub(super) fn code_params<'a>(code: &'a str, verifier: &'a str) -> [(&'static str, &'a str); 4] {
    [
        (param::GRANT_TYPE, GrantType::AuthorizationCode.as_str()),
        (param::CODE, code),
        (param::REDIRECT_URI, REDIRECT_URI),
        (param::CODE_VERIFIER, verifier),
    ]
}

#[tokio::test]
async fn authorization_code_is_exchanged_once_with_pkce() {
    let f = Fixture::new().await;
    let now = Timestamp::now();
    let login = login(&f, now, &[]).await;
    let code = issue_code(&f, &login, now).await;

    assert_eq!(
        reason(
            f.token(
                &login.client,
                &code_params(&code, &format!("{VERIFIER}x")),
                now
            )
            .await
        ),
        Reason::InvalidCodeVerifier
    );
    let code = issue_code(&f, &login, now).await;
    let response = f
        .token(&login.client, &code_params(&code, VERIFIER), now)
        .await
        .unwrap();
    let other_tab = issue_code(&f, &login, now).await;
    let other_tab = f
        .token(&login.client, &code_params(&other_tab, VERIFIER), now)
        .await
        .unwrap();
    assert_eq!(
        reason(
            f.token(&login.client, &code_params(&code, VERIFIER), now)
                .await
        ),
        Reason::ReplayedCode
    );
    assert_eq!(
        reason(
            f.refresh(
                &login.client,
                response.refresh_token.as_deref().unwrap(),
                now
            )
            .await
        ),
        Reason::StaleRefreshToken,
        "the replayed code's tokens are revoked"
    );
    f.refresh(
        &login.client,
        other_tab.refresh_token.as_deref().unwrap(),
        now,
    )
    .await
    .expect("tokens of other codes stay");
    assert_eq!(
        reason(
            f.token(&login.client, &code_params(&code, VERIFIER), now)
                .await
        ),
        Reason::InvalidCode,
        "a code revokes once"
    );

    let keys = f.keys().await;
    let access: AccessToken = verify(&response.access_token, &keys).unwrap();
    let id: IdToken = verify(response.id_token.as_deref().unwrap(), &keys).unwrap();
    let refresh: RefreshToken = verify(response.refresh_token.as_deref().unwrap(), &keys).unwrap();
    assert_eq!(access.sid, Some(login.session.id));
    assert_eq!(access.claims[claim::ACR], json!("1"));
    assert_eq!(id.sub, login.user.id);
    assert_eq!(id.nonce.as_deref(), Some("n-0S6_WzA2Mj"));
    assert!(id.at_hash.is_some());
    assert_eq!(id.claims[claim::EMAIL], json!("jane@example.com"));
    assert_eq!(id.claims[claim::NAME], json!("Jane Doe"));
    assert!(!id.claims.contains_key("realm_access"));
    assert_eq!(refresh.sid, login.session.id);
    assert!(access.exp <= (now + TimeDelta::minutes(30)).unix_seconds());
    assert!(verify::<AccessToken>(response.id_token.as_deref().unwrap(), &keys).is_err());
}

#[tokio::test]
async fn rotated_refresh_tokens_are_single_use() {
    let f = Fixture::new().await;
    f.update_realm(|realm| Realm {
        tokens: kc_model::realm::TokenSettings {
            refresh_tokens: RefreshTokenPolicy::Rotating { max_reuse: 0 },
            ..realm.tokens
        },
        ..realm
    })
    .await;
    let now = Timestamp::now();
    let login = login(&f, now, &[]).await;
    let code = issue_code(&f, &login, now).await;
    let first = f
        .token(&login.client, &code_params(&code, VERIFIER), now)
        .await
        .unwrap()
        .refresh_token
        .unwrap();
    let later = now + TimeDelta::seconds(5);
    let second = f.refresh(&login.client, &first, later).await.unwrap();
    assert!(second.id_token.is_some());
    assert_eq!(
        reason(f.refresh(&login.client, &first, later).await),
        Reason::StaleRefreshToken
    );
    assert_eq!(
        reason(
            f.refresh(
                &login.client,
                second.refresh_token.as_deref().unwrap(),
                later,
            )
            .await
        ),
        Reason::StaleRefreshToken,
        "a reused token ends its family: the thief's newer token goes with it"
    );
}

#[tokio::test]
async fn offline_access_binds_refresh_tokens_to_an_offline_session() {
    let f = Fixture::new().await;
    let now = Timestamp::now();
    let login = login(&f, now, &[scope::OFFLINE_ACCESS]).await;
    let code = issue_code(&f, &login, now).await;
    let response = f
        .token(&login.client, &code_params(&code, VERIFIER), now)
        .await
        .unwrap();
    let refresh: RefreshToken = verify(
        response.refresh_token.as_deref().unwrap(),
        f.keys().await.as_ref(),
    )
    .unwrap();
    assert_ne!(refresh.sid, login.session.id);
    let tx = f.store.begin(f.tenant.context()).await.unwrap();
    let offline = tx
        .user_sessions()
        .get(f.realm.context(), refresh.sid, now)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(offline.kind, SessionKind::Offline);
    assert!(
        response
            .scope
            .split(SPACE_DELIMITED)
            .any(|s| s == scope::OFFLINE_ACCESS)
    );
}

#[tokio::test]
async fn token_exchange_issues_a_token_to_a_client_in_the_subject_tokens_audience() {
    use kc_model::{
        Audience, AudienceClaim, MapperContainer, Mapping, ProtocolMapper, TokenTarget,
    };
    use kc_oidc::vocabulary::exchanged_token_type;

    let f = Fixture::new().await;
    let now = Timestamp::now();
    let (backend, _) = backend(&f, now).await;
    let backend = f
        .create(async |tx| {
            tx.clients()
                .update(Client {
                    protocol: kc_model::ClientProtocol::OpenIdConnect(Box::new(OidcSettings {
                        grant_types: [GrantType::TokenExchange].into(),
                        ..backend.oidc().unwrap().clone()
                    })),
                    ..backend.clone()
                })
                .await
                .unwrap()
        })
        .await;
    let login = login(&f, now, &[]).await;
    let spa = f
        .create(async |tx| {
            tx.clients()
                .update(login.client.clone().with_mapper(
                    "backend audience".parse().unwrap(),
                    ProtocolMapper::new(
                        Mapping::Audience(AudienceClaim {
                            audience: Audience::Client(backend.id),
                        }),
                        [TokenTarget::AccessToken],
                    ),
                ))
                .await
                .unwrap()
        })
        .await;
    let login = Login {
        client: spa,
        ..login
    };
    let code = issue_code(&f, &login, now).await;
    let subject = f
        .token(&login.client, &code_params(&code, VERIFIER), now)
        .await
        .unwrap()
        .access_token;

    let exchange = |token: &str| {
        [
            (param::GRANT_TYPE, GrantType::TokenExchange.as_str()),
            (param::SUBJECT_TOKEN, token),
            (
                param::SUBJECT_TOKEN_TYPE,
                exchanged_token_type::ACCESS_TOKEN,
            ),
        ]
        .map(|(name, value)| (name, value.to_owned()))
    };
    let params = exchange(&subject);
    let refs: Vec<(&str, &str)> = params.iter().map(|(n, v)| (*n, v.as_str())).collect();
    let exchanged = f.token(&backend, &refs, now).await.unwrap();
    assert_eq!(
        exchanged.issued_token_type,
        Some(exchanged_token_type::ACCESS_TOKEN)
    );
    let token: AccessToken = verify(&exchanged.access_token, f.keys().await.as_ref()).unwrap();
    assert_eq!(token.client_id, "backend");
    assert_eq!(token.sid, Some(login.session.id));
    assert_eq!(
        token.claims[claim::SUBJECT],
        Value::String(login.user.id.to_string())
    );

    let bogus = exchange("not-a-token");
    let refs: Vec<(&str, &str)> = bogus.iter().map(|(n, v)| (*n, v.as_str())).collect();
    assert_eq!(
        reason(f.token(&backend, &refs, now).await),
        Reason::InvalidSubjectToken
    );

    let key = dpop_key(DPOP_KEY);
    let code = issue_code(&f, &login, now).await;
    let bound = f
        .bound_token(
            &login.client,
            &code_params(&code, VERIFIER),
            Some(&key),
            now,
        )
        .await
        .unwrap();
    let params = exchange(&bound.access_token);
    let refs: Vec<(&str, &str)> = params.iter().map(|(n, v)| (*n, v.as_str())).collect();
    assert_eq!(
        reason(f.bound_token(&backend, &refs, Some(&key), now).await),
        Reason::ForeignBoundSubjectToken
    );
}

const ORDERS: &str = "orders";
const BILLING: &str = "billing";
const NOBODY: &str = "nobody";
const ORDERS_AUDIENCE: &str = "orders audience";
const BACKEND_AUDIENCE: &str = "backend audience";

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "one exchanging client, then every requested token type"
)]
async fn exchanges_keep_to_available_audiences_and_issue_the_requested_token_type() {
    use kc_model::{
        Audience, AudienceClaim, ExchangedRefreshTokens, MapperContainer, Mapping, ProtocolMapper,
        TokenTarget,
    };
    use kc_oidc::vocabulary::{NOT_APPLICABLE, exchanged_token_type};

    let f = Fixture::new().await;
    let now = Timestamp::now();
    let (orders, _) = f
        .create(async |tx| {
            let orders = tx
                .clients()
                .create(f.client(ORDERS, [GrantType::ClientCredentials]))
                .await
                .unwrap();
            let billing = tx
                .clients()
                .create(f.client(BILLING, [GrantType::ClientCredentials]))
                .await
                .unwrap();
            (orders, billing)
        })
        .await;
    let audience_of = |client: &Client| {
        ProtocolMapper::new(
            Mapping::Audience(AudienceClaim {
                audience: Audience::Client(client.id),
            }),
            [TokenTarget::AccessToken],
        )
    };
    let (backend, _) = backend(&f, now).await;
    let exchanging = |refresh: ExchangedRefreshTokens| Client {
        protocol: kc_model::ClientProtocol::OpenIdConnect(Box::new(OidcSettings {
            grant_types: [GrantType::TokenExchange, GrantType::RefreshToken].into(),
            exchanged_refresh_tokens: refresh,
            ..backend.oidc().unwrap().clone()
        })),
        ..backend
            .clone()
            .with_mapper(ORDERS_AUDIENCE.parse().unwrap(), audience_of(&orders))
    };
    let backend = f
        .create(async |tx| {
            tx.clients()
                .update(exchanging(ExchangedRefreshTokens::Disabled))
                .await
                .unwrap()
        })
        .await;
    let login = login(&f, now, &[]).await;
    let spa = f
        .create(async |tx| {
            tx.clients()
                .update(
                    login
                        .client
                        .clone()
                        .with_mapper(BACKEND_AUDIENCE.parse().unwrap(), audience_of(&backend)),
                )
                .await
                .unwrap()
        })
        .await;
    let login = Login {
        client: spa,
        ..login
    };
    let code = issue_code(&f, &login, now).await;
    let subject = f
        .token(&login.client, &code_params(&code, VERIFIER), now)
        .await
        .unwrap()
        .access_token;
    let base = [
        (param::GRANT_TYPE, GrantType::TokenExchange.as_str()),
        (param::SUBJECT_TOKEN, subject.as_str()),
        (
            param::SUBJECT_TOKEN_TYPE,
            exchanged_token_type::ACCESS_TOKEN,
        ),
    ];
    let with = |extra: &[(&'static str, &'static str)]| -> Vec<(&str, &str)> {
        base.iter().copied().chain(extra.iter().copied()).collect()
    };
    let audiences = |token: &str, keys: &KeyRing| {
        let token: AccessToken = verify(token, keys).unwrap();
        token.aud
    };
    let keys = f.keys().await;

    let kept = f
        .token(&backend, &with(&[(param::AUDIENCE, ORDERS)]), now)
        .await
        .unwrap();
    assert_eq!(
        audiences(&kept.access_token, &keys),
        BTreeSet::from([ORDERS.to_owned()])
    );
    assert_eq!(
        reason(
            f.token(
                &backend,
                &with(&[(param::AUDIENCE, ORDERS), (param::AUDIENCE, BILLING)]),
                now
            )
            .await
        ),
        Reason::AudienceNotAvailable(vec![BILLING.to_owned()]),
        "the backend's tokens are not for billing"
    );
    assert_eq!(
        reason(
            f.token(&backend, &with(&[(param::AUDIENCE, NOBODY)]), now)
                .await
        ),
        Reason::InvalidAudience
    );

    let refresh_type = (
        param::REQUESTED_TOKEN_TYPE,
        exchanged_token_type::REFRESH_TOKEN,
    );
    assert_eq!(
        reason(f.token(&backend, &with(&[refresh_type]), now).await),
        Reason::UnsupportedTokenType,
        "refresh tokens need the client's consent"
    );
    let backend = f
        .create(async |tx| {
            tx.clients()
                .update(exchanging(ExchangedRefreshTokens::SameSession))
                .await
                .unwrap()
        })
        .await;
    let refreshable = f
        .token(
            &backend,
            &with(&[refresh_type, (param::AUDIENCE, ORDERS)]),
            now,
        )
        .await
        .unwrap();
    assert_eq!(
        refreshable.issued_token_type,
        Some(exchanged_token_type::REFRESH_TOKEN)
    );
    let refreshed = f
        .refresh(&backend, &refreshable.refresh_token.unwrap(), now)
        .await
        .unwrap();
    assert_eq!(
        audiences(&refreshed.access_token, &keys),
        BTreeSet::from([ORDERS.to_owned()]),
        "refreshed tokens keep to the requested audience"
    );

    let id = f
        .token(
            &backend,
            &with(&[(param::REQUESTED_TOKEN_TYPE, exchanged_token_type::ID_TOKEN)]),
            now,
        )
        .await
        .unwrap();
    assert_eq!(id.token_type, NOT_APPLICABLE);
    assert_eq!(id.issued_token_type, Some(exchanged_token_type::ID_TOKEN));
    let id_token: IdToken = verify(&id.access_token, &keys).unwrap();
    assert_eq!(id_token.sub, login.user.id);

    let asking = f
        .create(async |tx| {
            tx.clients()
                .update(Client {
                    consent_required: true,
                    ..backend.clone()
                })
                .await
                .unwrap()
        })
        .await;
    assert_eq!(
        reason(f.token(&asking, &with(&[]), now).await),
        Reason::ExchangeConsentMissing,
        "clients asking for consent need it for exchanged scopes too"
    );
}

#[tokio::test]
async fn devices_poll_until_the_user_approves() {
    use kc_oidc::grant::{authorize_device, decide_device, pending_device};

    let f = Fixture::new().await;
    let now = Timestamp::now();
    let login = login(&f, now, &[]).await;
    let tv = f
        .create(async |tx| {
            tx.clients()
                .create(f.client("tv", [GrantType::DeviceCode, GrantType::RefreshToken]))
                .await
                .unwrap()
        })
        .await;
    let realm = f.realm.clone();
    let authorization = f
        .create(async |tx| {
            authorize_device(
                tx,
                &realm,
                &tv,
                &Params::parse([(param::SCOPE.to_owned(), "openid".to_owned())]).unwrap(),
                "https://idp.example/realms/main/device",
                now,
            )
            .await
            .unwrap()
        })
        .await;
    assert!(
        authorization
            .verification_uri_complete
            .contains("user_code=")
    );
    let poll = || {
        [
            (param::GRANT_TYPE, GrantType::DeviceCode.as_str()),
            (param::DEVICE_CODE, authorization.device_code.as_str()),
        ]
    };
    assert_eq!(
        reason(f.token(&tv, &poll(), now).await),
        Reason::AuthorizationPending
    );

    let typed = authorization.user_code.to_lowercase();
    f.create(async |tx| {
        assert!(
            pending_device(tx, &realm, &typed, now)
                .await
                .unwrap()
                .is_some()
        );
        assert!(
            decide_device(tx, &realm, &typed, Some(&login.session), now)
                .await
                .unwrap()
        );
    })
    .await;
    let tokens = f.token(&tv, &poll(), now).await.unwrap();
    assert!(tokens.refresh_token.is_some());
    assert!(tokens.id_token.is_some());
    let token: AccessToken = verify(&tokens.access_token, f.keys().await.as_ref()).unwrap();
    assert_eq!(token.client_id, "tv");
    assert_eq!(token.sid, Some(login.session.id));
    assert_eq!(
        reason(f.token(&tv, &poll(), now).await),
        Reason::ExpiredDeviceCode
    );
}

pub(super) const DPOP_KEY: &str = "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I";
const OTHER_DPOP_KEY: &str = "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs";

pub(super) fn dpop_key(jkt: &str) -> DpopKey {
    DpopKey {
        jkt: jkt.to_owned(),
    }
}

#[tokio::test]
async fn dpop_binds_tokens_of_public_clients_to_the_proven_key() {
    let f = Fixture::new().await;
    let now = Timestamp::now();
    let key = dpop_key(DPOP_KEY);
    let other = dpop_key(OTHER_DPOP_KEY);
    let login = login(&f, now, &[]).await;
    let code = issue_code(&f, &login, now).await;
    let response = f
        .bound_token(
            &login.client,
            &code_params(&code, VERIFIER),
            Some(&key),
            now,
        )
        .await
        .unwrap();
    assert_eq!(response.token_type, dpop::TOKEN_TYPE);
    let keys = f.keys().await;
    let access: AccessToken = verify(&response.access_token, &keys).unwrap();
    let refresh_token = response.refresh_token.unwrap();
    let refresh: RefreshToken = verify(&refresh_token, &keys).unwrap();
    assert_eq!(access.cnf.and_then(|cnf| cnf.jkt), Some(key.jkt.clone()));
    assert_eq!(refresh.cnf.and_then(|cnf| cnf.jkt), Some(key.jkt.clone()));
    assert!(!f.active(&response.access_token, now).await);

    let refreshing = [
        (param::GRANT_TYPE, GrantType::RefreshToken.as_str()),
        (param::REFRESH_TOKEN, refresh_token.as_str()),
    ];
    for proven in [None, Some(&other)] {
        assert_eq!(
            reason(f.bound_token(&login.client, &refreshing, proven, now).await),
            Reason::InvalidDpopProof(dpop::KEY_MISMATCH)
        );
    }
    let refreshed = f
        .bound_token(&login.client, &refreshing, Some(&key), now)
        .await
        .unwrap();
    assert_eq!(refreshed.token_type, dpop::TOKEN_TYPE);
}

#[tokio::test]
async fn codes_with_dpop_jkt_need_a_proof_of_that_key() {
    let f = Fixture::new().await;
    let now = Timestamp::now();
    let login = login(&f, now, &[]).await;
    for proven in [None, Some(dpop_key(OTHER_DPOP_KEY))] {
        let code = issue_bound_code(&f, &login, Some(DPOP_KEY), now).await;
        assert_eq!(
            reason(
                f.bound_token(
                    &login.client,
                    &code_params(&code, VERIFIER),
                    proven.as_ref(),
                    now
                )
                .await
            ),
            Reason::InvalidDpopProof(dpop::KEY_MISMATCH)
        );
    }
    let code = issue_bound_code(&f, &login, Some(DPOP_KEY), now).await;
    let response = f
        .bound_token(
            &login.client,
            &code_params(&code, VERIFIER),
            Some(&dpop_key(DPOP_KEY)),
            now,
        )
        .await
        .unwrap();
    assert_eq!(response.token_type, dpop::TOKEN_TYPE);
}

#[tokio::test]
async fn clients_requiring_dpop_get_no_bearer_tokens() {
    let f = Fixture::new().await;
    let now = Timestamp::now();
    let (client, _) = backend(&f, now).await;
    let client = f
        .create(async |tx| {
            let oidc = client.oidc().cloned().unwrap();
            tx.clients()
                .update(client.with_oidc(OidcSettings {
                    require_dpop: true,
                    ..oidc
                }))
                .await
                .unwrap()
        })
        .await;
    let params = [(param::GRANT_TYPE, GrantType::ClientCredentials.as_str())];
    assert_eq!(
        reason(f.token(&client, &params, now).await),
        Reason::InvalidDpopProof(dpop::MISSING)
    );
    let key = dpop_key(DPOP_KEY);
    let response = f
        .bound_token(&client, &params, Some(&key), now)
        .await
        .unwrap();
    assert_eq!(response.token_type, dpop::TOKEN_TYPE);
    let keys = f.keys().await;
    let access: AccessToken = verify(&response.access_token, &keys).unwrap();
    assert_eq!(access.cnf.and_then(|cnf| cnf.jkt), Some(key.jkt));
}

const CERTIFICATE: &str = "uT2rP9iY1Ru1C2Kt0bW1NGx9Ux6wAp1J4wB2rB0kVdw";
const OTHER_CERTIFICATE: &str = "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs";

fn thumbprint(text: &str) -> CertificateThumbprint {
    text.parse().unwrap()
}

/// `client` asking for tokens bound to its TLS client certificate.
async fn certificate_bound(f: &Fixture, client: Client) -> Client {
    f.create(async |tx| {
        let oidc = client.oidc().cloned().unwrap();
        tx.clients()
            .update(client.with_oidc(OidcSettings {
                certificate_binding: kc_model::CertificateBinding::Required,
                ..oidc
            }))
            .await
            .unwrap()
    })
    .await
}

#[tokio::test]
async fn certificate_bound_clients_get_tokens_bound_to_their_certificate() {
    let f = Fixture::new().await;
    let now = Timestamp::now();
    let (client, _) = backend(&f, now).await;
    let client = certificate_bound(&f, client).await;
    let params = [(param::GRANT_TYPE, GrantType::ClientCredentials.as_str())];
    assert_eq!(
        reason(f.token(&client, &params, now).await),
        Reason::CertificateBindingMismatch
    );
    let certificate = thumbprint(CERTIFICATE);
    let response = f
        .presenting(&client, &params, None, Some(&certificate), now)
        .await
        .unwrap();
    assert_eq!(response.token_type, kc_oidc::vocabulary::BEARER);
    let keys = f.keys().await;
    let access: AccessToken = verify(&response.access_token, &keys).unwrap();
    let cnf = access.cnf.unwrap();
    assert_eq!(cnf.certificate.as_deref(), Some(CERTIFICATE));
    assert_eq!(cnf.jkt, None);
    assert!(!f.active(&response.access_token, now).await);
}

#[tokio::test]
async fn public_clients_refresh_only_with_the_bound_certificate() {
    let f = Fixture::new().await;
    let now = Timestamp::now();
    let login = login(&f, now, &[]).await;
    let client = certificate_bound(&f, login.client.clone()).await;
    let login = Login { client, ..login };
    let certificate = thumbprint(CERTIFICATE);
    let code = issue_code(&f, &login, now).await;
    let refresh_token = f
        .presenting(
            &login.client,
            &code_params(&code, VERIFIER),
            None,
            Some(&certificate),
            now,
        )
        .await
        .unwrap()
        .refresh_token
        .unwrap();
    let keys = f.keys().await;
    let refresh: RefreshToken = verify(&refresh_token, &keys).unwrap();
    assert_eq!(
        refresh.cnf.and_then(|cnf| cnf.certificate).as_deref(),
        Some(CERTIFICATE)
    );
    let refreshing = [
        (param::GRANT_TYPE, GrantType::RefreshToken.as_str()),
        (param::REFRESH_TOKEN, refresh_token.as_str()),
    ];
    let other = thumbprint(OTHER_CERTIFICATE);
    for presented in [None, Some(&other)] {
        assert_eq!(
            reason(
                f.presenting(&login.client, &refreshing, None, presented, now)
                    .await
            ),
            Reason::CertificateBindingMismatch
        );
    }
    assert!(
        f.presenting(&login.client, &refreshing, None, Some(&certificate), now)
            .await
            .is_ok()
    );
}

const BANK: &str = "bank";
const OTHER_BANK: &str = "other-bank";
const OPENID: &str = "openid";
const JANE: &str = "jane";
const JANE_EMAIL: &str = "jane@example.com";
const NOBODY_HINT: &str = "nobody@example.com";
const CALLBACK_URI: &str =
    "https://idp.example/realms/main/protocol/openid-connect/ext/ciba/auth/callback";
const SHORT_EXPIRY_SECONDS: i64 = 30;

/// A confidential client with the CIBA grant that asks for consent.
async fn bank(f: &Fixture) -> Client {
    let client = Client {
        consent_required: true,
        ..f.client(BANK, [GrantType::Ciba, GrantType::RefreshToken])
            .with_authentication(ClientAuthentication::ClientSecret(ClientSecret::new(
                StoredSecret {
                    hash: hash_secret(SECRET),
                    expires_at: None,
                },
            )))
    };
    f.create(async |tx| tx.clients().create(client).await.unwrap())
        .await
}

fn backchannel_params(pairs: &[(&str, &str)]) -> Params {
    Params::parse(
        pairs
            .iter()
            .map(|(name, value)| ((*name).to_owned(), (*value).to_owned())),
    )
    .unwrap()
}

async fn start_backchannel(
    f: &Fixture,
    client: &Client,
    pairs: &[(&str, &str)],
    now: Timestamp,
) -> OAuthResult<kc_oidc::grant::ciba::StartedAuthentication> {
    let realm = f.realm.clone();
    let params = backchannel_params(pairs);
    f.create(async |tx| {
        kc_oidc::grant::ciba::start_authentication(tx, &realm, client, &params, CALLBACK_URI, now)
            .await
    })
    .await
}

async fn decide_backchannel(
    f: &Fixture,
    token: &str,
    status: kc_oidc::grant::ciba::ChannelStatus,
    now: Timestamp,
) -> OAuthResult<kc_oidc::grant::ciba::Decision> {
    let realm = f.realm.clone();
    let response = kc_oidc::grant::ciba::ChannelResponse { status };
    f.create(async |tx| {
        kc_oidc::grant::ciba::decide_authentication(tx, &realm, token, response, now).await
    })
    .await
}

#[tokio::test]
async fn backchannel_requests_poll_until_the_device_decides() {
    use kc_oidc::grant::ciba::{ChannelStatus, Consent, Verdict};

    let f = Fixture::new().await;
    let now = Timestamp::now();
    let login = login(&f, now, &[]).await;
    let bank = bank(&f).await;
    let started = start_backchannel(
        &f,
        &bank,
        &[(param::SCOPE, OPENID), (param::LOGIN_HINT, JANE_EMAIL)],
        now,
    )
    .await
    .unwrap();
    assert_eq!(started.channel.login_hint, login.user.username);
    assert_eq!(started.channel.consent, Consent::Required);
    assert_eq!(started.channel.callback_uri, CALLBACK_URI);
    let policy = &f.realm.oauth.ciba;
    assert_eq!(
        started.response.expires_in,
        i64::try_from(policy.expires_in.as_secs()).unwrap()
    );
    assert_eq!(started.response.interval, policy.interval.as_secs());
    let poll = [
        (param::GRANT_TYPE, GrantType::Ciba.as_str()),
        (param::AUTH_REQ_ID, started.response.auth_req_id.as_str()),
    ];
    assert_eq!(
        reason(f.token(&bank, &poll, now).await),
        Reason::AuthorizationPending
    );

    let token = started.channel.token.expose();
    let decision = decide_backchannel(&f, token, ChannelStatus::Succeed, now)
        .await
        .unwrap();
    let Verdict::Approved { session } = decision.verdict else {
        panic!("approved: {decision:?}");
    };
    assert_eq!(decision.user_id, login.user.id);
    assert_eq!(
        reason(decide_backchannel(&f, token, ChannelStatus::Cancelled, now).await),
        Reason::InvalidToken,
        "callback tokens are used once"
    );

    let tokens = f.token(&bank, &poll, now).await.unwrap();
    assert!(tokens.refresh_token.is_some());
    let keys = f.keys().await;
    let id: IdToken = verify(tokens.id_token.as_deref().unwrap(), &keys).unwrap();
    assert_eq!(id.sub, login.user.id);
    let access: AccessToken = verify(&tokens.access_token, &keys).unwrap();
    assert_eq!(access.client_id, bank.client_id);
    assert_eq!(access.sid, Some(session));
    assert_eq!(
        reason(f.token(&bank, &poll, now).await),
        Reason::ExpiredAuthenticationRequest
    );
    let consent = f
        .create(async |tx| {
            tx.user_consents()
                .get(f.realm.context(), login.user.id, bank.id)
                .await
                .unwrap()
        })
        .await;
    assert!(consent.is_some_and(|consent| !consent.scopes.is_empty()));
}

#[tokio::test]
async fn backchannel_requests_expire_and_can_be_turned_down() {
    use kc_oidc::grant::ciba::{ChannelStatus, Verdict};

    let f = Fixture::new().await;
    let now = Timestamp::now();
    let login = login(&f, now, &[]).await;
    let bank = bank(&f).await;
    let hinted = [(param::SCOPE, OPENID), (param::LOGIN_HINT, JANE)];
    let poll = |auth_req_id: &str| {
        [
            (param::GRANT_TYPE, GrantType::Ciba.as_str().to_owned()),
            (param::AUTH_REQ_ID, auth_req_id.to_owned()),
        ]
    };
    let polled = async |client: &Client, auth_req_id: &str, at: Timestamp| {
        let params = poll(auth_req_id);
        let params: Vec<(&str, &str)> = params
            .iter()
            .map(|(name, value)| (*name, value.as_str()))
            .collect();
        f.token(client, &params, at).await
    };

    let expiry = SHORT_EXPIRY_SECONDS.to_string();
    let short = start_backchannel(
        &f,
        &bank,
        &[hinted.as_slice(), &[(param::REQUESTED_EXPIRY, &expiry)]].concat(),
        now,
    )
    .await
    .unwrap();
    assert_eq!(short.response.expires_in, SHORT_EXPIRY_SECONDS);
    let expired = now + TimeDelta::seconds(SHORT_EXPIRY_SECONDS + 1);
    assert_eq!(
        reason(polled(&bank, &short.response.auth_req_id, expired).await),
        Reason::ExpiredAuthenticationRequest
    );

    let refused = start_backchannel(&f, &bank, &hinted, expired)
        .await
        .unwrap();
    let other = f
        .create(async |tx| {
            tx.clients()
                .create(Client {
                    id: kc_model::ClientId::generate(),
                    client_id: OTHER_BANK.parse().unwrap(),
                    ..bank.clone()
                })
                .await
                .unwrap()
        })
        .await;
    assert_eq!(
        reason(polled(&other, &refused.response.auth_req_id, now).await),
        Reason::AuthenticationRequestClientMismatch
    );
    let decision = decide_backchannel(
        &f,
        refused.channel.token.expose(),
        ChannelStatus::Unauthorized,
        now,
    )
    .await
    .unwrap();
    assert_eq!(decision.verdict, Verdict::Unauthorized);
    assert_eq!(decision.user_id, login.user.id);
    assert_eq!(
        reason(polled(&bank, &refused.response.auth_req_id, now).await),
        Reason::AccessDenied
    );

    assert_eq!(
        reason(
            start_backchannel(
                &f,
                &bank,
                &[(param::SCOPE, OPENID), (param::LOGIN_HINT, NOBODY_HINT)],
                now
            )
            .await
        ),
        Reason::UnknownUser
    );
    let without_grant = f
        .create(async |tx| {
            tx.clients()
                .update(Client {
                    protocol: kc_model::ClientProtocol::OpenIdConnect(Box::new(OidcSettings {
                        grant_types: [GrantType::RefreshToken].into(),
                        ..bank.oidc().unwrap().clone()
                    })),
                    ..bank.clone()
                })
                .await
                .unwrap()
        })
        .await;
    assert_eq!(
        reason(start_backchannel(&f, &without_grant, &hinted, now).await),
        Reason::GrantTypeNotAllowed
    );
}

#[tokio::test]
async fn a_client_has_one_backchannel_request_pending_per_user() {
    use kc_oidc::grant::ciba::ChannelStatus;

    let f = Fixture::new().await;
    let now = Timestamp::now();
    login(&f, now, &[]).await;
    let bank = bank(&f).await;
    let hinted = [(param::SCOPE, OPENID), (param::LOGIN_HINT, JANE)];

    let first = start_backchannel(&f, &bank, &hinted, now).await.unwrap();
    assert_eq!(
        reason(start_backchannel(&f, &bank, &hinted, now).await),
        Reason::AuthenticationRequestPending,
        "a second prompt while the first waits for the user"
    );
    assert_eq!(
        OAuthError::from(Reason::AuthenticationRequestPending).kind(),
        kc_oidc::OAuthErrorKind::AccessDenied
    );
    let other = f
        .create(async |tx| {
            tx.clients()
                .create(Client {
                    id: kc_model::ClientId::generate(),
                    client_id: OTHER_BANK.parse().unwrap(),
                    ..bank.clone()
                })
                .await
                .unwrap()
        })
        .await;
    start_backchannel(&f, &other, &hinted, now)
        .await
        .expect("another client's request is its own");

    decide_backchannel(
        &f,
        first.channel.token.expose(),
        ChannelStatus::Cancelled,
        now,
    )
    .await
    .unwrap();
    let second = start_backchannel(&f, &bank, &hinted, now)
        .await
        .expect("a new request once the user decided");

    let realm = f.realm.clone();
    f.create(async |tx| second.withdraw(tx, &realm, now).await)
        .await
        .unwrap();
    let third = start_backchannel(&f, &bank, &hinted, now)
        .await
        .expect("a new request once the undelivered one was withdrawn");

    let expired = now + TimeDelta::seconds(third.response.expires_in + 1);
    start_backchannel(&f, &bank, &hinted, expired)
        .await
        .expect("a new request once the pending one expired");
}

const NOTIFICATION_ENDPOINT: &str = "https://bank.example/ciba/notify";
const NOTIFICATION_TOKEN: &str = "8d67dc78-7faa-4d41-aabd-67707b374255";
const NOT_A_BEARER_TOKEN: &str = "not a bearer token";

#[tokio::test]
async fn ping_clients_send_notification_tokens_and_get_pinged() {
    use kc_model::realm::CibaDeliveryMode;
    use kc_model::{ClientCiba, ClientProtocol};
    use kc_oidc::grant::ciba::{ChannelStatus, NotificationToken, Ping, start_authentication};

    let f = Fixture::new().await;
    let now = Timestamp::now();
    login(&f, now, &[]).await;
    let bank = bank(&f).await;
    let hinted = [(param::SCOPE, OPENID), (param::LOGIN_HINT, JANE)];
    let with_token = |token| {
        [
            hinted.as_slice(),
            &[(param::CLIENT_NOTIFICATION_TOKEN, token)],
        ]
        .concat()
    };
    assert_eq!(
        reason(start_backchannel(&f, &bank, &with_token(NOTIFICATION_TOKEN), now).await),
        Reason::NotificationTokenInPollMode
    );

    let endpoint: Url = NOTIFICATION_ENDPOINT.parse().unwrap();
    let pinged = f
        .create(async |tx| {
            tx.clients()
                .update(Client {
                    protocol: ClientProtocol::OpenIdConnect(Box::new(OidcSettings {
                        ciba: ClientCiba {
                            delivery_mode: Some(CibaDeliveryMode::Ping),
                            notification_endpoint: Some(endpoint.clone()),
                        },
                        ..bank.oidc().unwrap().clone()
                    })),
                    ..bank.clone()
                })
                .await
                .unwrap()
        })
        .await;
    assert_eq!(
        reason(start_backchannel(&f, &pinged, &hinted, now).await),
        Reason::NotificationTokenRequired
    );
    assert_eq!(
        reason(start_backchannel(&f, &pinged, &with_token(NOT_A_BEARER_TOKEN), now).await),
        Reason::InvalidNotificationToken
    );
    let started = start_backchannel(&f, &pinged, &with_token(NOTIFICATION_TOKEN), now)
        .await
        .unwrap();
    let decision = decide_backchannel(
        &f,
        started.channel.token.expose(),
        ChannelStatus::Succeed,
        now,
    )
    .await
    .unwrap();
    assert_eq!(
        decision.ping,
        Some(Ping {
            endpoint,
            token: NotificationToken::parse(NOTIFICATION_TOKEN).unwrap(),
            auth_req_id: started.response.auth_req_id,
        })
    );

    let realm = Realm {
        oauth: kc_model::realm::OAuthPolicies {
            ciba: kc_model::realm::CibaPolicy {
                delivery_mode: CibaDeliveryMode::Ping,
                ..f.realm.oauth.ciba.clone()
            },
            ..f.realm.oauth.clone()
        },
        ..f.realm.clone()
    };
    let params = backchannel_params(&with_token(NOTIFICATION_TOKEN));
    let unreachable = f
        .create(async |tx| {
            start_authentication(tx, &realm, &bank, &params, CALLBACK_URI, now).await
        })
        .await;
    assert_eq!(reason(unreachable), Reason::NotificationEndpointMissing);
}

#[tokio::test]
async fn backchannel_requests_refuse_users_with_required_actions_pending() {
    use kc_model::vocabulary::required_action;
    use kc_oidc::grant::ciba::ChannelStatus;

    let f = Fixture::new().await;
    let now = Timestamp::now();
    login(&f, now, &[]).await;
    let bank = bank(&f).await;
    let hinted = [(param::SCOPE, OPENID), (param::LOGIN_HINT, JANE)];
    let started = start_backchannel(&f, &bank, &hinted, now).await.unwrap();
    let realm = f.realm.context();
    f.create(async |tx| {
        let jane = tx
            .users()
            .get_by_username(realm, &JANE.parse().unwrap())
            .await
            .unwrap()
            .unwrap();
        tx.users()
            .update(User {
                required_actions: [required_action::UPDATE_PASSWORD.parse().unwrap()].into(),
                ..jane
            })
            .await
            .unwrap();
    })
    .await;
    let token = started.channel.token.expose();
    assert_eq!(
        reason(decide_backchannel(&f, token, ChannelStatus::Succeed, now).await),
        Reason::UserInactive,
        "the action became pending while the request waited"
    );
    assert_eq!(
        reason(start_backchannel(&f, &bank, &hinted, now).await),
        Reason::UnknownUser
    );
}

#[tokio::test]
async fn holder_of_key_policies_need_a_certificate_for_every_token_request() {
    use kc_model::realm::{
        ClientPolicies, ClientPolicy, ClientProfile, Condition, Executor, PolicyState,
    };
    use kc_oidc::vocabulary::client_policy as refusal;

    let f = Fixture::new().await;
    let now = Timestamp::now();
    let (client, _) = backend(&f, now).await;
    let policies = Realm {
        client_policies: ClientPolicies {
            profiles: vec![ClientProfile {
                name: "bound".parse().unwrap(),
                description: None,
                executors: vec![Executor::HolderOfKey {
                    auto_configure: false,
                }],
            }],
            policies: vec![ClientPolicy {
                name: "everyone".parse().unwrap(),
                description: None,
                state: PolicyState::Enabled,
                conditions: vec![Condition::AnyClient],
                profiles: vec!["bound".parse().unwrap()],
            }],
        },
        ..f.realm.clone()
    };
    f.create(async |tx| tx.realms().update(policies).await.unwrap())
        .await;
    let params = [(param::GRANT_TYPE, GrantType::ClientCredentials.as_str())];
    assert_eq!(
        reason(f.token(&client, &params, now).await),
        Reason::PolicyViolation(refusal::HOLDER_OF_KEY)
    );
    let certificate = thumbprint(CERTIFICATE);
    assert!(
        f.presenting(&client, &params, None, Some(&certificate), now)
            .await
            .is_ok()
    );
}

#[tokio::test]
async fn bound_refresh_tokens_end_their_session_only_with_their_key() {
    use kc_model::realm::{
        ClientPolicies, ClientPolicy, ClientProfile, Condition, Executor, PolicyState,
    };
    use kc_oidc::endpoint::revoke;
    use kc_oidc::logout::{LoggedOut, log_out_with_refresh_token};
    use kc_oidc::vocabulary::client_policy as refusal;

    let f = Fixture::new().await;
    let now = Timestamp::now();
    let key = dpop_key(DPOP_KEY);
    let other = dpop_key(OTHER_DPOP_KEY);
    let login = login(&f, now, &[]).await;
    let code = issue_code(&f, &login, now).await;
    let token = f
        .bound_token(
            &login.client,
            &code_params(&code, VERIFIER),
            Some(&key),
            now,
        )
        .await
        .unwrap()
        .refresh_token
        .unwrap();
    let log_out = async |dpop| {
        f.requesting(&login.client, dpop, now, async |ctx| {
            log_out_with_refresh_token(ctx, &token).await
        })
        .await
    };
    assert_eq!(
        reason(log_out(Some(&other)).await),
        Reason::InvalidDpopProof(dpop::KEY_MISMATCH)
    );
    let logged_out = log_out(Some(&key)).await.unwrap();
    assert_eq!(logged_out.sessions.len(), 1);
    assert_eq!(logged_out.sessions[0].id, login.session.id);
    assert_eq!(log_out(Some(&key)).await.unwrap(), LoggedOut::default());

    let policies = Realm {
        client_policies: ClientPolicies {
            profiles: vec![ClientProfile {
                name: "bound".parse().unwrap(),
                description: None,
                executors: vec![Executor::Dpop {
                    auto_configure: false,
                }],
            }],
            policies: vec![ClientPolicy {
                name: "everyone".parse().unwrap(),
                description: None,
                state: PolicyState::Enabled,
                conditions: vec![Condition::AnyClient],
                profiles: vec!["bound".parse().unwrap()],
            }],
        },
        ..f.realm.clone()
    };
    f.create(async |tx| tx.realms().update(policies).await.unwrap())
        .await;
    let revoking = async |dpop| {
        f.requesting(&login.client, dpop, now, async |ctx| {
            revoke(ctx, &token).await
        })
        .await
    };
    for proven in [None, Some(&other)] {
        assert_eq!(
            reason(revoking(proven).await),
            Reason::PolicyViolation(refusal::DPOP)
        );
    }
    assert!(revoking(Some(&key)).await.is_ok());
}

#[tokio::test]
async fn introspection_adds_what_lightweight_access_tokens_leave_out() {
    let f = Fixture::new().await;
    let now = Timestamp::now();
    let (client, account) = backend(&f, now).await;
    let lightweight = client.clone().with_oidc(OidcSettings {
        access_token_format: kc_model::AccessTokenFormat::Lightweight,
        ..client.oidc().cloned().unwrap()
    });
    let response = f
        .token(
            &lightweight,
            &[(param::GRANT_TYPE, GrantType::ClientCredentials.as_str())],
            now,
        )
        .await
        .unwrap();
    let token: AccessToken = verify(&response.access_token, f.keys().await.as_ref()).unwrap();
    assert!(token.claims.get("realm_access").is_none());

    let introspected = f
        .requesting(&lightweight, None, now, async |ctx| {
            let endpoint = kc_oidc::endpoint::EndpointContext {
                tx: ctx.tx,
                realm: ctx.realm,
                issuer: ctx.issuer,
                registry: ctx.registry,
            };
            kc_oidc::endpoint::introspect(&endpoint, ctx.client, &response.access_token, None).await
        })
        .await
        .unwrap()
        .into_json();
    assert_eq!(introspected["active"], true);
    assert_eq!(introspected[claim::SUBJECT], json!(account.id.to_string()));
    assert_eq!(
        introspected["username"],
        json!(account.username.to_string())
    );
    assert_eq!(introspected["scope"], json!(token.scope));
    assert_eq!(introspected["jti"], json!(token.jti));
    assert_eq!(introspected["token_type"], "Bearer");
    let roles = introspected["realm_access"]["roles"].as_array().unwrap();
    assert!(roles.contains(&json!("reader")));
}

/// Says of every user that their account no longer stands.
struct Withdrawn;

#[async_trait::async_trait]
impl AccountStatus for Withdrawn {
    async fn current(&self, _: &Realm, _: &User, _: Timestamp) -> bool {
        false
    }

    async fn acts(&self, _: &Impersonation, _: UserSessionId, _: Timestamp) -> bool {
        false
    }
}

#[tokio::test]
async fn users_whose_account_no_longer_stands_get_no_tokens() {
    let f = Fixture::new().await;
    let now = Timestamp::now();
    let login = login(&f, now, &[scope::OFFLINE_ACCESS]).await;
    let code = issue_code(&f, &login, now).await;
    let tokens = f
        .token(&login.client, &code_params(&code, VERIFIER), now)
        .await
        .unwrap();
    let refresh = tokens.refresh_token.unwrap();
    let another = issue_code(&f, &login, now).await;

    let withdrawn = Fixture {
        accounts: Arc::new(Withdrawn),
        ..f
    };
    let later = now + TimeDelta::seconds(5);
    assert_eq!(
        reason(withdrawn.refresh(&login.client, &refresh, later).await),
        Reason::UserInactive,
        "the refresh token of a session, an offline one included"
    );
    assert_eq!(
        reason(
            withdrawn
                .token(&login.client, &code_params(&another, VERIFIER), later)
                .await
        ),
        Reason::UserInactive,
        "the code of a login"
    );
}
