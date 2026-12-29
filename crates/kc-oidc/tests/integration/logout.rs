use std::collections::BTreeSet;
use std::sync::Arc;

use async_trait::async_trait;
use kc_core::{default_keys, provision_tenant};
use kc_crypto::{KeyRing, generate_key};
use kc_model::realm::{
    ClientPolicies, ClientPolicy, ClientProfile, Condition, Executor, PolicyState,
};
use kc_model::{
    BackchannelLogout, Client, ClientId, ClientSession, KeyAlgorithm, OidcSettings, Realm, RealmId,
    RealmKeyId, RealmScoped, SessionKind, Tenant, TenantId, TimeDelta, Timestamp, User, UserId,
    UserSession, UserSessionId,
};
use kc_oidc::endpoint::EndpointContext;
use kc_oidc::logout::{
    BackchannelNotifier, BackchannelOutcome, LoggedOut, LogoutDecision, LogoutRequest,
    SessionScope, log_out_session, log_out_user, notify_backchannel,
};
use kc_oidc::vocabulary::{LOGOUT_TOKEN_LIFESPAN_SECS, client_policy as refusal, param};
use kc_oidc::{
    AccessToken, Claims, IdToken, Issuer, KeySource, LogoutToken, MapperRegistry, OAuthResult,
    Params, Reason, StoredKeys, TokenClaims, sign, verify,
};
use kc_storage::{Store, TenantTransaction};
use kc_storage_memory::MemoryStore;
use url::Url;

const ISSUER: &str = "https://idp.example/realms/main";
const REDIRECT_URI: &str = "https://app.example/callback";
const LOGGED_OUT: &str = "https://app.example/logged-out";
const BACKCHANNEL_URL: &str = "https://api.example/backchannel-logout";
const FRONTCHANNEL_URL: &str = "https://web.example/frontchannel-logout";
const STATE: &str = "af0ifjsldkj";
const PLAIN_LOGGED_OUT: &str = "http://app.example/logged-out";
const SECURE_URIS: &str = "secure-uris";
const REJECTED: u16 = 400;

struct Fixture {
    store: MemoryStore,
    tenant: Tenant,
    realm: Realm,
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
            store,
            tenant,
            realm,
        }
    }

    async fn create<T>(&self, f: impl AsyncFnOnce(&dyn TenantTransaction) -> T) -> T {
        let tx = self.store.begin(self.tenant.context()).await.unwrap();
        let created = f(tx.as_ref()).await;
        tx.commit().await.unwrap();
        created
    }

    async fn keys(&self) -> Arc<KeyRing> {
        let tx = self.store.begin(self.tenant.context()).await.unwrap();
        let ring = StoredKeys
            .key_ring(tx.as_ref(), self.realm.context())
            .await
            .unwrap();
        tx.rollback().await.unwrap();
        ring
    }

    async fn client(&self, client_id: &str, settings: OidcSettings) -> Client {
        let client = Client::new(
            ClientId::generate(),
            self.realm.context(),
            client_id.parse().unwrap(),
        )
        .with_oidc(OidcSettings {
            redirect_uris: BTreeSet::from([Url::parse(REDIRECT_URI).unwrap()]),
            ..settings
        });
        self.create(async |tx| tx.clients().create(client).await.unwrap())
            .await
    }

    /// Runs `f` in a transaction that commits when `f` succeeds.
    async fn endpoint<T>(
        &self,
        now: Timestamp,
        f: impl AsyncFnOnce(&EndpointContext<'_>) -> OAuthResult<T>,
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
        let ctx = EndpointContext {
            tx: tx.as_ref(),
            realm: &realm,
            issuer: Issuer {
                url: ISSUER,
                keys: &keys,
                now,
            },
            registry: &registry,
        };
        let result = f(&ctx).await;
        if result.is_ok() {
            tx.commit().await.unwrap();
        } else {
            tx.rollback().await.unwrap();
        }
        result
    }

    async fn validate(
        &self,
        params: &[(&str, &str)],
        now: Timestamp,
    ) -> OAuthResult<LogoutRequest> {
        let params = Params::parse(
            params
                .iter()
                .map(|(name, value)| ((*name).to_owned(), (*value).to_owned())),
        )?;
        self.endpoint(now, async |ctx| LogoutRequest::validate(ctx, &params).await)
            .await
    }

    async fn user_session(&self, id: UserSessionId, now: Timestamp) -> Option<UserSession> {
        let tx = self.store.begin(self.tenant.context()).await.unwrap();
        let session = tx
            .user_sessions()
            .get(self.realm.context(), id, now)
            .await
            .unwrap();
        tx.rollback().await.unwrap();
        session
    }
}

struct Login {
    user: User,
    session: UserSession,
}

/// A user with one session of `kind`, used by `clients`.
async fn login(f: &Fixture, now: Timestamp, kind: SessionKind, clients: &[&Client]) -> Login {
    let ctx = f.realm.context();
    let user = User::new(UserId::generate(), ctx, "jane".parse().unwrap(), now);
    let login = f
        .create(async |tx| {
            let user = tx.users().create(user).await.unwrap();
            let session = session_for(tx, &user, kind, now).await;
            Login { user, session }
        })
        .await;
    with_clients(f, &login.session, clients, now).await;
    login
}

async fn session_for(
    tx: &dyn TenantTransaction,
    user: &User,
    kind: SessionKind,
    now: Timestamp,
) -> UserSession {
    tx.user_sessions()
        .create(UserSession::new(
            UserSessionId::generate(),
            user.realm_context(),
            user.id,
            kind,
            now,
            now + TimeDelta::minutes(30),
        ))
        .await
        .unwrap()
}

async fn with_clients(f: &Fixture, session: &UserSession, clients: &[&Client], now: Timestamp) {
    f.create(async |tx| {
        for client in clients {
            tx.client_sessions()
                .put(ClientSession::new(
                    session,
                    client.id,
                    now,
                    now + TimeDelta::minutes(30),
                ))
                .await
                .unwrap();
        }
    })
    .await;
}

fn id_token(client: &Client, login: &Login, exp: Timestamp) -> IdToken {
    IdToken {
        iss: ISSUER.to_owned(),
        sub: login.user.id,
        aud: BTreeSet::from([client.client_id.to_string()]),
        exp: exp.unix_seconds(),
        iat: (exp - TimeDelta::minutes(5)).unix_seconds(),
        jti: UserSessionId::generate().to_string(),
        azp: client.client_id.clone(),
        sid: Some(login.session.id),
        nonce: None,
        at_hash: None,
        c_hash: None,
        claims: Claims::new(),
    }
}

fn signed<T: TokenClaims>(claims: &T, keys: &KeyRing, algorithm: KeyAlgorithm) -> String {
    sign(claims, keys.signer(algorithm).unwrap()).unwrap()
}

fn reason<T: std::fmt::Debug>(result: OAuthResult<T>) -> Reason {
    result.unwrap_err().reason().clone()
}

fn app_settings() -> OidcSettings {
    OidcSettings {
        post_logout_redirect_uris: BTreeSet::from([Url::parse(LOGGED_OUT).unwrap()]),
        ..OidcSettings::default()
    }
}

#[tokio::test]
async fn expired_id_token_hints_name_the_client_and_session() {
    let f = Fixture::new().await;
    let now = Timestamp::now();
    let app = f.client("app", app_settings()).await;
    let login = login(&f, now, SessionKind::Online, &[&app]).await;
    let hint = signed(
        &id_token(&app, &login, now - TimeDelta::hours(1)),
        f.keys().await.as_ref(),
        KeyAlgorithm::Rs256,
    );

    let request = f
        .validate(
            &[
                (param::ID_TOKEN_HINT, &hint),
                (param::POST_LOGOUT_REDIRECT_URI, LOGGED_OUT),
                (param::STATE, STATE),
                (param::UI_LOCALES, "de en"),
            ],
            now,
        )
        .await
        .unwrap();

    assert_eq!(
        request.client.as_ref().map(|client| client.id),
        Some(app.id)
    );
    let hint = request.hint.clone().unwrap();
    assert_eq!(hint.subject, login.user.id);
    assert_eq!(hint.session, Some(login.session.id));
    assert_eq!(
        request.redirect.as_ref().unwrap().location().as_str(),
        format!("{LOGGED_OUT}?state={STATE}")
    );
    let locales: Vec<&str> = request
        .ui_locales
        .iter()
        .map(kc_model::Locale::as_str)
        .collect();
    assert_eq!(locales, ["de", "en"]);
    assert_eq!(hint.age, kc_oidc::logout::HintAge::Expired);
    assert_eq!(
        request.decide(None),
        LogoutDecision::Confirm(login.session.id)
    );
    assert_eq!(
        request.decide(Some(login.session.id)),
        LogoutDecision::Confirm(login.session.id),
        "an expired hint never skips the confirmation"
    );
}

#[tokio::test]
async fn hints_must_be_id_tokens_of_this_issuer() {
    let f = Fixture::new().await;
    let now = Timestamp::now();
    let app = f.client("app", app_settings()).await;
    let login = login(&f, now, SessionKind::Online, &[&app]).await;
    let keys = f.keys().await;
    let foreign_key = generate_key(
        RealmKeyId::generate(),
        f.realm.context(),
        KeyAlgorithm::Es256,
        now,
    )
    .unwrap();
    let foreign = KeyRing::load(&[foreign_key]).unwrap();
    let claims = id_token(&app, &login, now);
    let access_token = AccessToken {
        iss: ISSUER.to_owned(),
        aud: BTreeSet::new(),
        exp: now.unix_seconds(),
        iat: now.unix_seconds(),
        jti: claims.jti.clone(),
        client_id: app.client_id.clone(),
        azp: None,
        typ: None,
        sid: Some(login.session.id),
        scope: String::new(),
        act: None,
        may_act: None,
        cnf: None,
        authorization: None,
        claims: Claims::new(),
    };

    for hint in [
        signed(
            &IdToken {
                iss: "https://other.example/realms/main".to_owned(),
                ..claims.clone()
            },
            &keys,
            KeyAlgorithm::Rs256,
        ),
        signed(
            &IdToken {
                aud: BTreeSet::from(["web".to_owned()]),
                ..claims.clone()
            },
            &keys,
            KeyAlgorithm::Rs256,
        ),
        signed(&access_token, &keys, KeyAlgorithm::Rs256),
        signed(&claims, &foreign, KeyAlgorithm::Es256),
        "not-a-jwt".to_owned(),
    ] {
        assert_eq!(
            reason(f.validate(&[(param::ID_TOKEN_HINT, &hint)], now).await),
            Reason::InvalidIdTokenHint
        );
    }
}

#[tokio::test]
async fn client_and_redirect_uri_are_checked() {
    let f = Fixture::new().await;
    let now = Timestamp::now();
    let app = f.client("app", app_settings()).await;
    f.client(
        "web",
        OidcSettings {
            post_logout_redirect_uris: BTreeSet::from([Url::parse(LOGGED_OUT).unwrap()]),
            ..OidcSettings::default()
        },
    )
    .await;
    let disabled = Client {
        enabled: false,
        ..Client::new(
            ClientId::generate(),
            f.realm.context(),
            "disabled".parse().unwrap(),
        )
    };
    f.create(async |tx| tx.clients().create(disabled).await.unwrap())
        .await;
    let login = login(&f, now, SessionKind::Online, &[&app]).await;
    let hint = signed(
        &id_token(&app, &login, now),
        f.keys().await.as_ref(),
        KeyAlgorithm::Rs256,
    );

    assert_eq!(
        reason(
            f.validate(
                &[(param::ID_TOKEN_HINT, &hint), (param::CLIENT_ID, "web")],
                now
            )
            .await
        ),
        Reason::LogoutClientMismatch
    );
    for unknown in ["missing", "disabled", "not a client id!"] {
        assert_eq!(
            reason(f.validate(&[(param::CLIENT_ID, unknown)], now).await),
            Reason::UnknownClient
        );
    }
    assert_eq!(
        reason(
            f.validate(&[(param::POST_LOGOUT_REDIRECT_URI, LOGGED_OUT)], now)
                .await
        ),
        Reason::PostLogoutRedirectWithoutClient
    );
    assert_eq!(
        reason(
            f.validate(
                &[
                    (param::CLIENT_ID, "app"),
                    (param::POST_LOGOUT_REDIRECT_URI, REDIRECT_URI)
                ],
                now
            )
            .await
        ),
        Reason::PostLogoutRedirectUriMismatch
    );

    let without_hint = f
        .validate(
            &[
                (param::CLIENT_ID, "web"),
                (param::POST_LOGOUT_REDIRECT_URI, LOGGED_OUT),
            ],
            now,
        )
        .await
        .unwrap();
    assert_eq!(
        without_hint.redirect.as_ref().unwrap().location().as_str(),
        LOGGED_OUT
    );
    assert_eq!(
        without_hint.decide(Some(login.session.id)),
        LogoutDecision::Confirm(login.session.id)
    );
}

#[tokio::test]
async fn client_policies_check_logout_requests() {
    let f = Fixture::new().await;
    let now = Timestamp::now();
    let logged_out = [LOGGED_OUT, PLAIN_LOGGED_OUT].map(|uri| Url::parse(uri).unwrap());
    f.client(
        "web",
        OidcSettings {
            post_logout_redirect_uris: logged_out.into(),
            ..OidcSettings::default()
        },
    )
    .await;
    let client_policies = ClientPolicies {
        profiles: vec![ClientProfile {
            name: SECURE_URIS.parse().unwrap(),
            description: None,
            executors: vec![Executor::SecureClientUris {
                allow_loopback: false,
            }],
        }],
        policies: vec![ClientPolicy {
            name: SECURE_URIS.parse().unwrap(),
            description: None,
            state: PolicyState::Enabled,
            conditions: vec![Condition::AnyClient],
            profiles: vec![SECURE_URIS.parse().unwrap()],
        }],
    };
    let realm = Realm {
        client_policies,
        ..f.realm.clone()
    };
    f.create(async |tx| tx.realms().update(realm).await.unwrap())
        .await;

    let leaving = |uri| {
        [
            (param::CLIENT_ID, "web"),
            (param::POST_LOGOUT_REDIRECT_URI, uri),
        ]
    };
    assert_eq!(
        reason(f.validate(&leaving(PLAIN_LOGGED_OUT), now).await),
        Reason::PolicyViolation(refusal::CLIENT_URIS)
    );
    assert!(f.validate(&leaving(LOGGED_OUT), now).await.is_ok());
}

/// Accepts logout tokens it can verify with the realm's keys.
struct VerifyingClients {
    keys: Arc<KeyRing>,
}

#[async_trait]
impl BackchannelNotifier for VerifyingClients {
    async fn notify(&self, url: &Url, logout_token: &str) -> BackchannelOutcome {
        match verify::<LogoutToken>(logout_token, &self.keys) {
            Ok(_) if url.as_str() == BACKCHANNEL_URL => BackchannelOutcome::Delivered,
            Ok(_) => BackchannelOutcome::Unreachable,
            Err(_) => BackchannelOutcome::Rejected { status: REJECTED },
        }
    }
}

fn backchannel(session_required: bool) -> OidcSettings {
    OidcSettings {
        backchannel_logout: Some(BackchannelLogout {
            url: Url::parse(BACKCHANNEL_URL).unwrap(),
            session_required,
            revoke_offline_sessions: true,
        }),
        ..OidcSettings::default()
    }
}

#[tokio::test]
async fn logging_out_a_session_ends_it_and_names_the_clients_to_tell() {
    let f = Fixture::new().await;
    let now = Timestamp::now();
    let api = f.client("api", backchannel(true)).await;
    let web = f
        .client(
            "web",
            OidcSettings {
                frontchannel_logout_url: Some(Url::parse(FRONTCHANNEL_URL).unwrap()),
                ..OidcSettings::default()
            },
        )
        .await;
    let app = f.client("app", app_settings()).await;
    let login = login(&f, now, SessionKind::Online, &[&api, &web, &app]).await;

    let (logged_out, deliveries) = f
        .endpoint(now, async |ctx| {
            let logged_out = log_out_session(ctx, login.session.id).await?;
            let deliveries = logged_out.backchannel_deliveries(&ctx.issuer, ctx.realm)?;
            Ok((logged_out, deliveries))
        })
        .await
        .unwrap();

    assert_eq!(f.user_session(login.session.id, now).await, None);
    let tx = f.store.begin(f.tenant.context()).await.unwrap();
    let client_sessions = tx
        .client_sessions()
        .list_for_session(f.realm.context(), login.session.id, now)
        .await
        .unwrap();
    tx.rollback().await.unwrap();
    assert_eq!(client_sessions, []);
    assert_eq!(logged_out.sessions, std::slice::from_ref(&login.session));

    let [delivery] = deliveries.as_slice() else {
        panic!("expected one back-channel delivery");
    };
    assert_eq!(delivery.client, api.client_id);
    let keys = f.keys().await;
    let token: LogoutToken = verify(&delivery.token.token, &keys).unwrap();
    assert!(verify::<IdToken>(&delivery.token.token, &keys).is_err());
    assert_eq!(token.iss, ISSUER);
    assert_eq!(token.aud, BTreeSet::from(["api".to_owned()]));
    assert_eq!(token.sub, login.user.id);
    assert_eq!(token.sid, Some(login.session.id));
    assert!(token.events.revoke_offline_access);
    assert_eq!(token.exp - token.iat, LOGOUT_TOKEN_LIFESPAN_SECS);

    let reports = notify_backchannel(&VerifyingClients { keys }, deliveries).await;
    assert_eq!(
        reports
            .iter()
            .map(|report| report.outcome)
            .collect::<Vec<_>>(),
        [BackchannelOutcome::Delivered]
    );

    let frontchannel: Vec<String> = logged_out
        .frontchannel_urls(ISSUER)
        .into_iter()
        .map(String::from)
        .collect();
    assert_eq!(
        frontchannel,
        [format!(
            "{FRONTCHANNEL_URL}?iss=https%3A%2F%2Fidp.example%2Frealms%2Fmain&sid={}",
            login.session.id
        )]
    );
    assert_eq!(logged_out.frontchannel[0].client.id, web.id);

    let again = f
        .endpoint(now, async |ctx| {
            log_out_session(ctx, login.session.id).await
        })
        .await
        .unwrap();
    assert_eq!(again, LoggedOut::default());
}

#[tokio::test]
async fn logging_out_a_user_spares_offline_sessions_unless_asked() {
    let f = Fixture::new().await;
    let now = Timestamp::now();
    let api = f.client("api", backchannel(false)).await;
    let online = login(&f, now, SessionKind::Online, &[&api]).await;
    let later = now + TimeDelta::seconds(1);
    let offline = f
        .create(async |tx| session_for(tx, &online.user, SessionKind::Offline, later).await)
        .await;
    with_clients(&f, &offline, &[&api], later).await;

    let online_only = f
        .endpoint(later, async |ctx| {
            log_out_user(ctx, online.user.id, SessionScope::Online).await
        })
        .await
        .unwrap();
    assert_eq!(online_only.sessions, std::slice::from_ref(&online.session));
    assert_eq!(f.user_session(online.session.id, later).await, None);
    assert_eq!(
        f.user_session(offline.id, later).await,
        Some(offline.clone())
    );

    let all = f
        .endpoint(later, async |ctx| {
            let logged_out = log_out_user(ctx, online.user.id, SessionScope::All).await?;
            let deliveries = logged_out.backchannel_deliveries(&ctx.issuer, ctx.realm)?;
            Ok((logged_out, deliveries))
        })
        .await
        .unwrap();
    assert_eq!(all.0.sessions, std::slice::from_ref(&offline));
    assert_eq!(f.user_session(offline.id, later).await, None);
    let [delivery] = all.1.as_slice() else {
        panic!("expected one back-channel delivery");
    };
    assert_eq!(delivery.session, offline.id);
    let token: LogoutToken = verify(&delivery.token.token, f.keys().await.as_ref()).unwrap();
    assert_eq!(token.sid, None);
}
