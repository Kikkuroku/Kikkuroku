mod encryption;

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::num::NonZeroU32;

use async_trait::async_trait;
use kc_core::{default_keys, provision_tenant};
use kc_crypto::{generate_secret, verify_secret};
use kc_model::duration::days;
use kc_model::realm::{
    AllowedScopes, ClientPolicies, ClientPolicy, ClientProfile, Condition, Executor, HostCheck,
    PolicyState, RegistrationPolicies, RegistrationPolicy, TrustedHost, TrustedHosts,
};
use kc_model::vocabulary::scope;
use kc_model::{
    ClientAuthentication, ClientInitialAccess, ClientInitialAccessId, ClientScope, ClientScopeId,
    DomainName, GrantType, InitialAccessToken, Quotas, Realm, RealmId, RegistrationAuth,
    ScopeBinding, Tenant, TenantId, TimeDelta, Timestamp,
};
use kc_oidc::registration::{
    ClientInformation, ClientMetadata, HostResolver, Registered, Registrar,
};
use kc_oidc::vocabulary::{metadata, registration};
use kc_oidc::{OAuthResult, Reason};
use kc_storage::{Store, TenantTransaction};
use kc_storage_memory::MemoryStore;
use serde_json::json;

const REDIRECT_URI: &str = "https://app.example/callback";
const FRAGMENT_URI: &str = "https://app.example/callback#section";
const FOREIGN_URI: &str = "https://elsewhere.example/callback";
const CLIENT_NAME: &str = "Reports";
const RENAMED: &str = "Quarterly reports";
const UNKNOWN: &str = "unknown";
const IMPLICIT: &str = "token";
const INTERNAL_SCOPE: &str = "internal";
const MANAGED_AT: &str = "https://idp.example/realms/main/clients-registrations/openid-connect/";
const APP_HOST: &str = "app.example";
const GATEWAY: &str = "gateway.example";
const TRUSTED_ADDRESS: &str = "192.0.2.1";
const GATEWAY_ADDRESS: &str = "198.51.100.7";
const OTHER_ADDRESS: &str = "203.0.113.9";
const ROTATION: &str = "rotation";

/// Resolves the gateway's name only.
struct KnownHosts;

#[async_trait]
impl HostResolver for KnownHosts {
    async fn addresses(&self, name: &DomainName) -> Vec<IpAddr> {
        BTreeMap::from([(GATEWAY, address(GATEWAY_ADDRESS))])
            .get(name.as_str())
            .copied()
            .into_iter()
            .collect()
    }
}

fn address(raw: &str) -> IpAddr {
    raw.parse().unwrap()
}

struct Fixture {
    store: MemoryStore,
    tenant: Tenant,
    realm: Realm,
    sender: Option<IpAddr>,
    quotas: Quotas,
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
            sender: None,
            quotas: Quotas::default(),
        }
    }

    fn with_policies(self, client_registration: RegistrationPolicies) -> Self {
        Self {
            realm: Realm {
                client_registration,
                ..self.realm
            },
            ..self
        }
    }

    /// The fixture with client secrets rotating under one policy for every client.
    fn rotating(self, executor: Executor) -> Self {
        let client_policies = ClientPolicies {
            profiles: vec![ClientProfile {
                name: ROTATION.parse().unwrap(),
                description: None,
                executors: vec![executor],
            }],
            policies: vec![ClientPolicy {
                name: ROTATION.parse().unwrap(),
                description: None,
                state: PolicyState::Enabled,
                conditions: vec![Condition::AnyClient],
                profiles: vec![ROTATION.parse().unwrap()],
            }],
        };
        Self {
            realm: Realm {
                client_policies,
                ..self.realm
            },
            ..self
        }
    }

    fn with_quotas(self, quotas: Quotas) -> Self {
        Self { quotas, ..self }
    }

    fn sent_from(self, sender: &str) -> Self {
        Self {
            sender: Some(address(sender)),
            ..self
        }
    }

    async fn within<T>(&self, f: impl AsyncFnOnce(&dyn TenantTransaction) -> T) -> T {
        let tx = self.store.begin(self.tenant.context()).await.unwrap();
        let done = f(tx.as_ref()).await;
        tx.commit().await.unwrap();
        done
    }

    fn registrar<'a>(&'a self, tx: &'a dyn TenantTransaction) -> Registrar<'a> {
        Registrar {
            tx,
            realm: &self.realm,
            sender: self.sender,
            resolver: &KnownHosts,
            quotas: self.quotas,
        }
    }

    /// An initial access token allowing `count` registrations.
    async fn initial_access(&self, count: u32) -> String {
        let (secret, hash) = generate_secret().unwrap();
        let access = ClientInitialAccess::new(
            ClientInitialAccessId::generate(),
            self.realm.context(),
            hash,
            NonZeroU32::new(count).unwrap(),
            Timestamp::now(),
            None,
        );
        let id = access.id;
        self.within(async |tx| tx.client_initial_access().create(access).await)
            .await
            .unwrap();
        InitialAccessToken { id, secret }.to_string()
    }

    async fn register(
        &self,
        token: Option<&str>,
        metadata: ClientMetadata,
    ) -> OAuthResult<Registered> {
        let now = Timestamp::now();
        self.within(async |tx| {
            let registrar = self.registrar(tx);
            let auth = registrar.admitted(token, now).await?;
            registrar.register(auth, metadata, now).await
        })
        .await
    }

    async fn registered(&self, metadata: ClientMetadata) -> Registered {
        let token = self.initial_access(1).await;
        self.register(Some(&token), metadata).await.unwrap()
    }

    async fn information(&self, registered: &Registered) -> ClientInformation {
        let scopes = self
            .within(async |tx| tx.client_scopes().list(self.realm.context()).await)
            .await
            .unwrap();
        ClientInformation::of(registered, &scopes, MANAGED_AT.to_owned())
    }

    /// `registered` as read with `token`.
    async fn authorized(&self, registered: &Registered, token: &str) -> OAuthResult<Registered> {
        let client_id = registered.client.client_id.as_str();
        self.within(async |tx| {
            let registrar = self.registrar(tx);
            let found = registrar.authorized(client_id, token).await?;
            registrar.read(found).await
        })
        .await
    }

    async fn update(
        &self,
        registered: &Registered,
        metadata: ClientMetadata,
    ) -> OAuthResult<Registered> {
        self.update_at(registered, metadata, Timestamp::now()).await
    }

    async fn update_at(
        &self,
        registered: &Registered,
        metadata: ClientMetadata,
        now: Timestamp,
    ) -> OAuthResult<Registered> {
        let registered = registered.clone();
        self.within(async |tx| self.registrar(tx).update(registered, metadata, now).await)
            .await
    }

    async fn unregister(&self, registered: &Registered) -> OAuthResult<()> {
        self.within(async |tx| self.registrar(tx).unregister(registered).await)
            .await
    }

    async fn scope(&self, name: &str) -> ClientScope {
        let scope = ClientScope::new(
            ClientScopeId::generate(),
            self.realm.context(),
            name.parse().unwrap(),
        );
        self.within(async |tx| tx.client_scopes().create(scope).await)
            .await
            .unwrap()
    }
}

fn web_app() -> ClientMetadata {
    ClientMetadata {
        redirect_uris: vec![REDIRECT_URI.to_owned()],
        client_name: Some(CLIENT_NAME.to_owned()),
        ..ClientMetadata::default()
    }
}

fn refused<T: std::fmt::Debug>(result: OAuthResult<T>) -> Reason {
    result.unwrap_err().reason().clone()
}

#[tokio::test]
async fn registrations_need_an_initial_access_token() {
    let f = Fixture::new().await;
    assert!(matches!(
        refused(f.register(None, web_app()).await),
        Reason::RegistrationRefused(_)
    ));
    assert_eq!(
        refused(f.register(Some(UNKNOWN), web_app()).await),
        Reason::InvalidInitialAccessToken
    );

    let token = f.initial_access(1).await;
    let registered = f.register(Some(&token), web_app()).await.unwrap();
    assert_eq!(
        refused(f.register(Some(&token), web_app()).await),
        Reason::InvalidInitialAccessToken
    );

    let client = &registered.client;
    assert_eq!(client.name.as_deref(), Some(CLIENT_NAME));
    assert!(matches!(
        client.authentication,
        ClientAuthentication::ClientSecret(_)
    ));
    assert_eq!(
        client.oidc().unwrap().grant_types,
        [GrantType::AuthorizationCode, GrantType::RefreshToken].into()
    );
    assert_eq!(client.client_scopes, f.realm.defaults.client_scopes);

    let information = f.information(&registered).await;
    assert_eq!(information.client_id, client.client_id.as_str());
    assert!(information.client_secret.is_some());
    assert_eq!(information.client_secret_expires_at, Some(0));
    assert_eq!(
        information.token_endpoint_auth_method,
        metadata::AUTH_METHOD_CLIENT_SECRET_BASIC
    );
    assert_eq!(information.response_types, [metadata::RESPONSE_TYPE_CODE]);
    assert_eq!(information.redirect_uris, [REDIRECT_URI]);
}

#[tokio::test]
async fn registration_access_tokens_rotate_on_updates() {
    let f = Fixture::new().await;
    let registered = f.registered(web_app()).await;
    let first = registered.token.to_string();

    let read = f.authorized(&registered, &first).await.unwrap();
    assert_eq!(read.client.name.as_deref(), Some(CLIENT_NAME));
    assert!(read.secret.is_none());
    let information = f.information(&read).await;
    assert!(information.client_secret.is_none());
    assert_eq!(information.registration_access_token, first);

    let other = f.registered(web_app()).await;
    assert_eq!(
        refused(f.authorized(&other, &first).await),
        Reason::InvalidRegistrationToken
    );

    let updated = f
        .update(
            &read,
            ClientMetadata {
                client_id: Some(read.client.client_id.to_string()),
                ..web_app()
            },
        )
        .await
        .unwrap();
    assert!(updated.secret.is_none());
    let second = updated.token.to_string();
    assert_ne!(second, first);
    assert_eq!(
        refused(f.authorized(&registered, &first).await),
        Reason::InvalidRegistrationToken
    );
    assert!(f.authorized(&updated, &second).await.is_ok());
}

#[tokio::test]
async fn updates_replace_the_metadata() {
    let f = Fixture::new().await;
    let registered = f.registered(web_app()).await;
    let client_id = registered.client.client_id.to_string();

    assert!(matches!(
        refused(f.update(&registered, web_app()).await),
        Reason::InvalidClientMetadata(_)
    ));

    let public = f
        .update(
            &registered,
            ClientMetadata {
                client_id: Some(client_id.clone()),
                client_name: Some(RENAMED.to_owned()),
                token_endpoint_auth_method: Some(metadata::AUTH_METHOD_NONE.to_owned()),
                scope: Some(scope::PHONE.to_owned()),
                ..web_app()
            },
        )
        .await
        .unwrap();
    assert_eq!(public.client.name.as_deref(), Some(RENAMED));
    assert_eq!(public.client.authentication, ClientAuthentication::None);
    assert!(public.secret.is_none());
    let information = f.information(&public).await;
    assert_eq!(information.scope, scope::PHONE);
    assert_eq!(
        information.token_endpoint_auth_method,
        metadata::AUTH_METHOD_NONE
    );
    assert_eq!(
        public
            .client
            .scopes_bound_as(ScopeBinding::Optional)
            .count(),
        1
    );

    let confidential = f
        .update(
            &public,
            ClientMetadata {
                client_id: Some(client_id),
                ..web_app()
            },
        )
        .await
        .unwrap();
    assert!(confidential.secret.is_some());
    assert!(matches!(
        confidential.client.authentication,
        ClientAuthentication::ClientSecret(_)
    ));
}

#[tokio::test]
async fn unregistered_clients_are_gone() {
    let f = Fixture::new().await;
    let registered = f.registered(web_app()).await;
    let token = registered.token.to_string();
    let client = registered.client.clone();
    f.unregister(&registered).await.unwrap();
    let gone = f
        .within(async |tx| tx.clients().get(f.realm.context(), client.id).await)
        .await
        .unwrap();
    assert!(gone.is_none());
    assert_eq!(
        refused(f.authorized(&registered, &token).await),
        Reason::InvalidRegistrationToken
    );
}

#[tokio::test]
async fn client_credentials_registrations_get_a_service_account() {
    let f = Fixture::new().await;
    let registered = f
        .registered(ClientMetadata {
            grant_types: Some(vec![GrantType::ClientCredentials.as_str().to_owned()]),
            ..ClientMetadata::default()
        })
        .await;
    let account = f
        .within(async |tx| {
            tx.users()
                .get_service_account(f.realm.context(), registered.client.id)
                .await
        })
        .await
        .unwrap();
    assert!(account.is_some());
    assert_eq!(
        f.information(&registered).await.response_types,
        Vec::<&str>::new()
    );
}

#[tokio::test]
async fn invalid_metadata_is_refused() {
    let f = Fixture::new().await;
    let refusals = [
        ClientMetadata {
            client_id: Some(CLIENT_NAME.to_owned()),
            ..web_app()
        },
        ClientMetadata {
            grant_types: Some(vec![UNKNOWN.to_owned()]),
            ..web_app()
        },
        ClientMetadata {
            response_types: Some(vec![IMPLICIT.to_owned()]),
            ..web_app()
        },
        ClientMetadata {
            scope: Some(UNKNOWN.to_owned()),
            ..web_app()
        },
        ClientMetadata {
            token_endpoint_auth_method: Some(metadata::AUTH_METHOD_PRIVATE_KEY_JWT.to_owned()),
            ..web_app()
        },
        ClientMetadata {
            token_endpoint_auth_method: Some(UNKNOWN.to_owned()),
            ..web_app()
        },
        ClientMetadata {
            client_uri: Some(UNKNOWN.to_owned()),
            ..web_app()
        },
    ];
    for metadata in refusals {
        let token = f.initial_access(1).await;
        let described = format!("{metadata:?}");
        assert!(
            matches!(
                refused(f.register(Some(&token), metadata).await),
                Reason::InvalidClientMetadata(_)
            ),
            "{described}"
        );
    }

    let redirects = [
        ClientMetadata::default(),
        ClientMetadata {
            redirect_uris: vec![FRAGMENT_URI.to_owned()],
            ..ClientMetadata::default()
        },
        ClientMetadata {
            redirect_uris: vec![UNKNOWN.to_owned()],
            ..ClientMetadata::default()
        },
    ];
    for metadata in redirects {
        let token = f.initial_access(1).await;
        let described = format!("{metadata:?}");
        assert!(
            matches!(
                refused(f.register(Some(&token), metadata).await),
                Reason::InvalidRedirectUri(_)
            ),
            "{described}"
        );
    }

    let token = f.initial_access(1).await;
    let keyed = f
        .register(
            Some(&token),
            ClientMetadata {
                token_endpoint_auth_method: Some(metadata::AUTH_METHOD_PRIVATE_KEY_JWT.to_owned()),
                jwks: Some(json!({"keys": []})),
                ..web_app()
            },
        )
        .await
        .unwrap();
    assert!(keyed.secret.is_none());
    assert_eq!(f.information(&keyed).await.jwks, Some(json!({"keys": []})));
}

fn trusting(hosts: &[&str]) -> RegistrationPolicy {
    RegistrationPolicy::TrustedHosts(TrustedHosts {
        hosts: hosts
            .iter()
            .map(|host| TrustedHost::parse(host).unwrap())
            .collect(),
        checks: [HostCheck::Sender, HostCheck::ClientUris].into(),
    })
}

fn anonymous(policies: Vec<RegistrationPolicy>) -> RegistrationPolicies {
    RegistrationPolicies {
        anonymous: policies,
        ..RegistrationPolicies::default()
    }
}

fn authenticated(policies: Vec<RegistrationPolicy>) -> RegistrationPolicies {
    RegistrationPolicies {
        authenticated: policies,
        ..RegistrationPolicies::default()
    }
}

fn is_refused<T: std::fmt::Debug>(result: OAuthResult<T>) -> bool {
    matches!(refused(result), Reason::RegistrationRefused(_))
}

#[tokio::test]
async fn anonymous_registrations_come_from_trusted_hosts() {
    let f = Fixture::new().await.sent_from(TRUSTED_ADDRESS);
    assert!(is_refused(f.register(None, web_app()).await));

    let policies = RegistrationPolicies::default()
        .anonymous
        .into_iter()
        .map(|policy| match policy {
            RegistrationPolicy::TrustedHosts(_) => trusting(&[TRUSTED_ADDRESS, GATEWAY, APP_HOST]),
            other => other,
        })
        .collect();
    let f = f.with_policies(anonymous(policies));
    let registered = f.register(None, web_app()).await.unwrap();
    let client = &registered.client;
    assert!(client.consent_required);
    assert!(!client.full_scope_allowed);
    assert_eq!(
        client
            .registration
            .as_ref()
            .map(|registration| registration.auth),
        Some(RegistrationAuth::Anonymous)
    );
    let token = registered.token.to_string();
    assert!(f.authorized(&registered, &token).await.is_ok());

    let foreign = ClientMetadata {
        redirect_uris: vec![FOREIGN_URI.to_owned()],
        ..web_app()
    };
    assert!(is_refused(f.register(None, foreign).await));

    let f = f.sent_from(GATEWAY_ADDRESS);
    assert!(f.register(None, web_app()).await.is_ok());
    let f = f.sent_from(OTHER_ADDRESS);
    assert!(is_refused(f.register(None, web_app()).await));
    assert!(is_refused(f.authorized(&registered, &token).await));
    assert!(is_refused(f.unregister(&registered).await));
}

#[tokio::test]
async fn subdomains_are_trusted_for_client_uris() {
    let f = Fixture::new()
        .await
        .sent_from(TRUSTED_ADDRESS)
        .with_policies(anonymous(vec![RegistrationPolicy::TrustedHosts(
            TrustedHosts {
                hosts: [TrustedHost::parse(&["*.", "example"].concat()).unwrap()].into(),
                checks: [HostCheck::ClientUris].into(),
            },
        )]));
    assert!(f.register(None, web_app()).await.is_ok());
    let foreign = ClientMetadata {
        redirect_uris: vec![REDIRECT_URI.replace(APP_HOST, GATEWAY_ADDRESS)],
        ..web_app()
    };
    assert!(is_refused(f.register(None, foreign).await));
}

#[tokio::test]
async fn key_and_notification_endpoints_are_client_uris_of_trusted_hosts() {
    let f = Fixture::new()
        .await
        .sent_from(TRUSTED_ADDRESS)
        .with_policies(anonymous(vec![RegistrationPolicy::TrustedHosts(
            TrustedHosts {
                hosts: [TrustedHost::parse(APP_HOST).unwrap()].into(),
                checks: [HostCheck::ClientUris].into(),
            },
        )]));
    let authenticating = |jwks_uri: &str| ClientMetadata {
        token_endpoint_auth_method: Some(metadata::AUTH_METHOD_PRIVATE_KEY_JWT.to_owned()),
        jwks_uri: Some(jwks_uri.to_owned()),
        ..web_app()
    };
    let encrypting = |jwks_uri: &str| ClientMetadata {
        jwks_uri: Some(jwks_uri.to_owned()),
        ..web_app()
    };
    let notified = |endpoint: &str| ClientMetadata {
        backchannel_client_notification_endpoint: Some(endpoint.to_owned()),
        ..web_app()
    };
    let untrusted =
        Reason::RegistrationRefused([registration::UNTRUSTED_URI, FOREIGN_URI].concat());
    let registered = f.register(None, web_app()).await.unwrap();
    let namings: [fn(&str) -> ClientMetadata; 3] = [authenticating, encrypting, notified];
    for naming in namings {
        assert_eq!(
            refused(f.register(None, naming(FOREIGN_URI)).await),
            untrusted
        );
        assert_eq!(
            refused(
                f.update(&registered, in_place(&registered, naming(FOREIGN_URI)))
                    .await
            ),
            untrusted
        );
        assert!(f.register(None, naming(REDIRECT_URI)).await.is_ok());
    }
}

/// `metadata` naming the client `registered` is, as updates must.
fn in_place(registered: &Registered, metadata: ClientMetadata) -> ClientMetadata {
    ClientMetadata {
        client_id: Some(registered.client.client_id.to_string()),
        ..metadata
    }
}

#[tokio::test]
async fn registrations_stop_at_the_client_limit() {
    let f = Fixture::new().await;
    let count = f
        .within(async |tx| tx.clients().count(f.realm.context()).await)
        .await
        .unwrap();
    let limit = NonZeroU32::new(u32::try_from(count).unwrap() + 1).unwrap();
    let f = f.with_policies(authenticated(vec![RegistrationPolicy::MaxClients {
        limit,
    }]));
    let registered = f.registered(web_app()).await;
    let token = f.initial_access(1).await;
    assert!(is_refused(f.register(Some(&token), web_app()).await));
    let renamed = ClientMetadata {
        client_id: Some(registered.client.client_id.to_string()),
        client_name: Some(RENAMED.to_owned()),
        ..web_app()
    };
    assert!(f.update(&registered, renamed).await.is_ok());
}

#[tokio::test]
async fn registrations_stop_at_the_tenant_s_client_quota() {
    let f = Fixture::new().await;
    let count = f
        .within(async |tx| tx.clients().count(f.realm.context()).await)
        .await
        .unwrap();
    let f = f.with_quotas(Quotas {
        clients: Some(count + 1),
        ..Quotas::default()
    });
    let registered = f.registered(web_app()).await;
    let token = f.initial_access(1).await;
    assert_eq!(
        refused(f.register(Some(&token), web_app()).await),
        Reason::RegistrationRefused(registration::QUOTA_REACHED.to_owned())
    );
    let renamed = ClientMetadata {
        client_id: Some(registered.client.client_id.to_string()),
        client_name: Some(RENAMED.to_owned()),
        ..web_app()
    };
    assert!(f.update(&registered, renamed).await.is_ok());
}

#[tokio::test]
async fn registered_clients_keep_to_allowed_scopes() {
    let f = Fixture::new().await;
    let internal = f.scope(INTERNAL_SCOPE).await;
    let asking = |scopes: &str| ClientMetadata {
        scope: Some(scopes.to_owned()),
        ..web_app()
    };
    let token = f.initial_access(1).await;
    assert!(is_refused(
        f.register(Some(&token), asking(INTERNAL_SCOPE)).await
    ));
    let registered = f.registered(asking(scope::PHONE)).await;
    let widened = ClientMetadata {
        client_id: Some(registered.client.client_id.to_string()),
        ..asking(INTERNAL_SCOPE)
    };
    assert!(is_refused(f.update(&registered, widened.clone()).await));

    let f = f.with_policies(authenticated(vec![RegistrationPolicy::AllowedScopes(
        AllowedScopes {
            scopes: [internal.name.clone()].into(),
            realm_defaults: true,
        },
    )]));
    let widened = f.update(&registered, widened).await.unwrap();
    assert_eq!(
        widened.client.client_scopes.get(&internal.id),
        Some(&ScopeBinding::Optional)
    );
}

#[tokio::test]
async fn disabled_registrations_wait_for_an_administrator() {
    let f = Fixture::new()
        .await
        .with_policies(authenticated(vec![RegistrationPolicy::ClientDisabled]));
    let registered = f.registered(web_app()).await;
    assert!(!registered.client.enabled);
    assert_eq!(
        refused(
            f.authorized(&registered, &registered.token.to_string())
                .await
        ),
        Reason::InvalidRegistrationToken
    );
}

#[tokio::test]
async fn rotating_secrets_are_renewed_by_updates_near_their_expiry() {
    let lifespan = days(30);
    let f = Fixture::new().await.rotating(Executor::SecretRotation {
        lifespan,
        grace_period: days(2),
        renewal_window: days(10),
    });
    let before = Timestamp::now();
    let registered = f.registered(web_app()).await;
    let issued = registered.secret.clone().unwrap();
    let information = f.information(&registered).await;
    let lifespan = TimeDelta::try_from(lifespan).unwrap();
    assert!(information.client_secret_expires_at >= Some((before + lifespan).unix_seconds()));

    let metadata = ClientMetadata {
        client_id: Some(registered.client.client_id.to_string()),
        ..web_app()
    };
    let kept = f.update(&registered, metadata.clone()).await.unwrap();
    assert!(kept.secret.is_none());
    assert_eq!(kept.client.authentication, registered.client.authentication);

    let later = Timestamp::now() + TimeDelta::days(25);
    let renewed = f.update_at(&kept, metadata, later).await.unwrap();
    let secret = renewed.secret.clone().unwrap();
    let information = f.information(&renewed).await;
    assert_eq!(information.client_secret.as_deref(), Some(secret.expose()));
    assert_eq!(
        information.client_secret_expires_at,
        Some((later + lifespan).unix_seconds())
    );
    let ClientAuthentication::ClientSecret(stored) = &renewed.client.authentication else {
        panic!("expected secret authentication");
    };
    assert!(verify_secret(&stored.current.hash, secret.expose()));
    let previous = stored.previous.as_ref().unwrap();
    assert!(verify_secret(&previous.hash, issued.expose()));
    assert_eq!(previous.expires_at, Some(later + TimeDelta::days(2)));
}
