use std::sync::Arc;

use kc_authn::{Failure, FlowContext, FlowEngine, FlowResult, LoginRequest, Page, builtin};
use kc_broker::testkit::{FakeClientCheck, FakeIdp};
use kc_broker::{
    Arrival, Broker, BrokerContext, BrokerResult, BrokeredIdentity, Connectors, FirstLogin,
    LoginState, OidcConnector, Refusal, take_pending_login, with_first_login,
    with_first_login_steps,
};
use kc_core::user_profile::ValidatorRegistry;
use kc_core::{default_keys, first_broker_login_flow, provision_tenant, requested_scopes};
use kc_crypto::{HashVerifiers, KeyRing, hash_secret};
use kc_federation::Federations;
use kc_model::{
    AuthenticationSession, AuthenticationSessionId, AuthorizationRequest, Client, ClientId,
    IdentityProvider, IdentityProviderId, IdentityProviderMapper, IdentityProviderMapperId,
    IdpMapping, OidcProviderConfig, ProviderClientAuthentication, Quotas, Realm, RealmId, Secret,
    Tenant, TenantId, TimeDelta, Timestamp, User,
};
use kc_oidc::authorize::AuthorizationResponse;
use kc_oidc::{Issuer, Params};
use kc_storage::{Store, TenantTransaction};
use kc_storage_memory::MemoryStore;
use serde_json::Value;
use url::Url;

pub(crate) const ISSUER: &str = "https://auth.example/t/acme/realms/main";
pub(crate) const IDP: &str = "https://idp.example";
pub(crate) const ALIAS: &str = "corp";
pub(crate) const CLIENT_ID: &str = "realm-client";
pub(crate) const CLIENT_SECRET: &str = "s3cret";

/// How a brokered login ended, the first broker login flow run without answers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum LoggedIn {
    SignedIn(User),
    /// The flow waits for the answer to the page.
    Page(Page),
    Refused(Refusal),
    Failed(Failure),
}

pub(crate) struct Fixture {
    pub(crate) store: MemoryStore,
    pub(crate) tenant: Tenant,
    pub(crate) realm: Realm,
    pub(crate) client: Client,
    pub(crate) keys: KeyRing,
    pub(crate) idp: FakeIdp,
    pub(crate) provider: IdentityProvider,
    pub(crate) broker: Broker,
    pub(crate) federations: Federations,
    pub(crate) quotas: Quotas,
    /// What first logins check the reviewed profile with.
    pub(crate) validators: ValidatorRegistry,
}

impl Fixture {
    /// A realm with the provider `corp` behind a fake provider knowing `users`.
    pub(crate) async fn new(
        users: impl IntoIterator<Item = Value>,
        change: impl FnOnce(IdentityProvider) -> IdentityProvider,
    ) -> Self {
        Self::with_check(users, change, |_| {
            FakeClientCheck::Secret(Secret::new(CLIENT_SECRET))
        })
        .await
    }

    pub(crate) async fn with_check(
        users: impl IntoIterator<Item = Value>,
        change: impl FnOnce(IdentityProvider) -> IdentityProvider,
        check: impl FnOnce(&KeyRing) -> FakeClientCheck,
    ) -> Self {
        let store = MemoryStore::new();
        let now = Timestamp::now();
        let tenant = Tenant::new(TenantId::generate(), "acme".parse().unwrap(), now);
        let realm_id = RealmId::generate();
        let realm_keys = default_keys(tenant.context().realm(realm_id), now)
            .await
            .unwrap();
        let keys = KeyRing::load(&realm_keys).unwrap();
        let (tenant, realm) = provision_tenant(
            &store,
            tenant,
            realm_id,
            "main".parse().unwrap(),
            realm_keys,
        )
        .await
        .unwrap();
        let idp = users.into_iter().fold(
            FakeIdp::new(IDP, CLIENT_ID, check(&keys)),
            FakeIdp::with_user,
        );
        let tx = store.begin(tenant.context()).await.unwrap();
        let client = tx
            .clients()
            .create(Client::new(
                ClientId::generate(),
                realm.context(),
                "app".parse().unwrap(),
            ))
            .await
            .unwrap();
        let provider = tx
            .identity_providers()
            .create(change(IdentityProvider::new(
                IdentityProviderId::generate(),
                realm.context(),
                ALIAS.parse().unwrap(),
                OidcProviderConfig::new(
                    IDP,
                    CLIENT_ID.parse().unwrap(),
                    ProviderClientAuthentication::ClientSecretBasic {
                        secret: Secret::new(CLIENT_SECRET),
                    },
                )
                .into(),
            )))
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
            client,
            keys,
            idp,
            provider,
            broker,
            federations: Federations::default(),
            quotas: Quotas::default(),
            validators: ValidatorRegistry::new(),
        }
    }

    pub(crate) async fn tx(&self) -> Box<dyn TenantTransaction> {
        self.store.begin(self.tenant.context()).await.unwrap()
    }

    pub(crate) fn context<'a>(&'a self, tx: &'a dyn TenantTransaction) -> BrokerContext<'a> {
        BrokerContext {
            tx,
            realm: &self.realm,
            issuer: Issuer {
                url: ISSUER,
                keys: &self.keys,
                now: Timestamp::now(),
            },
        }
    }

    pub(crate) async fn mapper(&self, mapping: IdpMapping) -> IdentityProviderMapper {
        let tx = self.tx().await;
        let id = IdentityProviderMapperId::generate();
        let mapper = tx
            .identity_provider_mappers()
            .create(IdentityProviderMapper::new(
                id,
                self.realm.context(),
                self.provider.alias.clone(),
                id.to_string().parse().unwrap(),
                mapping,
            ))
            .await
            .unwrap();
        tx.commit().await.unwrap();
        mapper
    }

    pub(crate) async fn create_user(&self, user: impl FnOnce(&Realm) -> User) -> User {
        let tx = self.tx().await;
        let user = tx.users().create(user(&self.realm)).await.unwrap();
        tx.commit().await.unwrap();
        user
    }

    /// Starts a login: the session remembering it, and where the browser signs in.
    pub(crate) async fn start(&self) -> (AuthenticationSession, Url) {
        let tx = self.tx().await;
        let now = Timestamp::now();
        let session = tx
            .authentication_sessions()
            .create(AuthenticationSession::new(
                AuthenticationSessionId::generate(),
                self.realm.context(),
                hash_secret("binding"),
                self.client.id,
                AuthorizationRequest::openid_connect(Url::parse("https://app.example/cb").unwrap()),
                now,
                now + TimeDelta::minutes(30),
            ))
            .await
            .unwrap();
        let started = self
            .broker
            .start(self.context(tx.as_ref()), session, &self.provider)
            .await
            .unwrap();
        let session = tx
            .authentication_sessions()
            .update(started.session)
            .await
            .unwrap();
        tx.commit().await.unwrap();
        let AuthorizationResponse::Redirect(location) = started.to else {
            panic!("a redirect to the provider")
        };
        (session, location)
    }

    /// Starts a login, lets `subject` sign in at the provider and returns the answer's
    /// parameters with the session they belong to.
    pub(crate) async fn answer(&self, subject: &str) -> (AuthenticationSession, Params) {
        let (session, location) = self.start().await;
        let callback = self.idp.sign_in(&location, subject).await;
        assert!(callback.as_str().starts_with(ISSUER));
        (session, params(&callback))
    }

    /// The identity in the answer.
    pub(crate) async fn identify(
        &self,
        session: AuthenticationSession,
        params: &Params,
    ) -> BrokerResult<BrokeredIdentity> {
        let state = LoginState::of(params).unwrap();
        let (_, pending) = take_pending_login(session, &self.provider.alias, &state).unwrap();
        let tx = self.tx().await;
        self.broker
            .identity(self.context(tx.as_ref()), &self.provider, &pending, params)
            .await
    }

    /// A whole brokered login of `subject`; a first broker login runs the built-in flow.
    pub(crate) async fn log_in(&self, subject: &str) -> LoggedIn {
        let (session, params) = self.answer(subject).await;
        let identity = self.identify(session.clone(), &params).await.unwrap();
        let tx = self.tx().await;
        let arrival = self
            .broker
            .sign_in(self.context(tx.as_ref()), &self.provider, &identity)
            .await
            .unwrap();
        let logged_in = match arrival {
            Arrival::SignedIn(user) => LoggedIn::SignedIn(*user),
            Arrival::Refused(refusal) => LoggedIn::Refused(refusal),
            Arrival::FirstLogin(first) => self.first_login(tx.as_ref(), session, &first).await,
        };
        tx.commit().await.unwrap();
        logged_in
    }

    async fn first_login(
        &self,
        tx: &dyn TenantTransaction,
        session: AuthenticationSession,
        first: &FirstLogin,
    ) -> LoggedIn {
        let engine = FlowEngine::new(with_first_login_steps(builtin::built_in()));
        let request = LoginRequest {
            compensations: kc_authn::Compensations::default(),
            now: Timestamp::now(),
            ip_address: None,
            sso: None,
            issuer: Url::parse(ISSUER).unwrap(),
            client_certificate: None,
        };
        let scopes = requested_scopes(
            tx,
            self.realm.context(),
            &self.client,
            session.request.scope(),
        )
        .await
        .unwrap();
        let ctx = FlowContext {
            tx,
            realm: &self.realm,
            client: &self.client,
            request: &request,
            scopes: &scopes,
            validators: &self.validators,
            federation: &self.federations,
            verifiers: &HashVerifiers::built_in(),
            breaches: &kc_core::NoBreachSource,
            quotas: self.quotas,
        };
        let flow = first_broker_login_flow(self.realm.context());
        let session = with_first_login(session, first).unwrap();
        match engine.run(ctx, &flow, session, None).await.unwrap().result {
            FlowResult::Authenticated(user) => self.complete(tx, first, user).await,
            FlowResult::Challenge(page) => LoggedIn::Page(page),
            FlowResult::Failed(failure) => LoggedIn::Failed(failure),
            FlowResult::Redirect(redirect) => panic!("unexpected redirect {redirect:?}"),
        }
    }

    /// Ends the first broker login of `first` as `user`.
    pub(crate) async fn complete(
        &self,
        tx: &dyn TenantTransaction,
        first: &FirstLogin,
        user: User,
    ) -> LoggedIn {
        match self
            .broker
            .complete(self.context(tx), &self.provider, first, user)
            .await
            .unwrap()
        {
            Ok(user) => LoggedIn::SignedIn(user),
            Err(refusal) => LoggedIn::Refused(refusal),
        }
    }
}

pub(crate) fn params(url: &Url) -> Params {
    Params::parse(url.query_pairs().into_owned()).unwrap()
}

pub(crate) fn signed_in(logged_in: LoggedIn) -> User {
    match logged_in {
        LoggedIn::SignedIn(user) => user,
        other => panic!("signed in expected, got {other:?}"),
    }
}
