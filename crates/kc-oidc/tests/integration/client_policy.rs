use chrono::{TimeDelta, TimeZone, Utc};
use kc_core::{default_keys, provision_tenant};
use kc_crypto::{JwkSet, hash_secret};
use kc_model::duration::days;
use kc_model::realm::{
    AccessType, ClientPolicies, ClientPolicy, ClientProfile, Condition, Executor, PolicyState,
    SignatureAlgorithm, UpdaterContext,
};
use kc_model::vocabulary::client_profile;
use kc_model::{
    AuthorizationRequest, BackchannelLogout, CertificateBinding, CertificateIdentity, Client,
    ClientAuthentication, ClientCiba, ClientEncryption, ClientId, ClientSecret,
    ContentEncryptionAlgorithm, GrantType, JweAlgorithms, JwksSource, KeyManagementAlgorithm,
    OidcRequest, OidcSettings, Realm, RealmId, RequestObjectRequirement, RequestedAcr,
    ResponseSigning, Role, RoleId, SecretHash, StoredSecret, Tenant, TenantId, Timestamp,
    WebOrigin, WebOrigins,
};
use kc_oidc::authorize::RequestForm;
use kc_oidc::client_policy::{PolicyEvent, Setup, configured, enforce};
use kc_oidc::vocabulary::client_policy as refusal;
use kc_oidc::{OAuthResult, Reason};
use kc_storage::Store;
use kc_storage_memory::MemoryStore;
use url::Url;

const SECURE_REDIRECT: &str = "https://app.example/callback";
const PLAIN_REDIRECT: &str = "http://app.example/callback";
const LOOPBACK_REDIRECT: &str = "http://127.0.0.1:8000/callback";
const CLIENT_ID: &str = "app";
const PROFILE: &str = "strict";
const POLICY: &str = "everyone";
const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
const FRESH_SECRET: &str = "fresh secret";
const ISSUED_SECRET: &str = "issued secret";

struct Fixture {
    store: MemoryStore,
    tenant: Tenant,
    realm: Realm,
}

impl Fixture {
    async fn new() -> Self {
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
        Self {
            store,
            tenant,
            realm,
        }
    }

    /// The fixture with one policy applying `executors` where `conditions` select.
    fn with(self, conditions: Vec<Condition>, executors: Vec<Executor>) -> Self {
        let client_policies = ClientPolicies {
            profiles: vec![ClientProfile {
                name: PROFILE.parse().unwrap(),
                description: None,
                executors,
            }],
            policies: vec![ClientPolicy {
                name: POLICY.parse().unwrap(),
                description: None,
                state: PolicyState::Enabled,
                conditions,
                profiles: vec![PROFILE.parse().unwrap()],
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

    async fn configured(&self, client: Client, context: UpdaterContext) -> OAuthResult<Client> {
        self.set_up(
            client,
            Setup {
                context,
                now: Utc::now(),
                fresh_secret: &hash_secret(FRESH_SECRET),
            },
        )
        .await
    }

    async fn set_up(&self, client: Client, setup: Setup<'_>) -> OAuthResult<Client> {
        let tx = self.store.begin(self.tenant.context()).await.unwrap();
        let configured = configured(tx.as_ref(), &self.realm, client, setup).await;
        tx.rollback().await.unwrap();
        configured
    }

    async fn enforce(&self, event: PolicyEvent<'_>) -> OAuthResult<()> {
        let tx = self.store.begin(self.tenant.context()).await.unwrap();
        let enforced = enforce(tx.as_ref(), &self.realm, event).await;
        tx.rollback().await.unwrap();
        enforced
    }

    fn client(&self, redirect: &str) -> Client {
        Client::new(
            ClientId::generate(),
            self.realm.context(),
            CLIENT_ID.parse().unwrap(),
        )
        .with_oidc(OidcSettings {
            redirect_uris: [Url::parse(redirect).unwrap()].into(),
            ..OidcSettings::default()
        })
    }
}

fn reason<T: std::fmt::Debug>(result: OAuthResult<T>) -> Reason {
    result.unwrap_err().reason().clone()
}

#[tokio::test]
async fn auto_configuring_executors_set_clients_up() {
    let f = Fixture::new().await.with(
        vec![Condition::UpdaterContext {
            contexts: [UpdaterContext::InitialAccessToken].into(),
        }],
        vec![
            Executor::PushedRequests {
                auto_configure: true,
            },
            Executor::Dpop {
                auto_configure: true,
            },
            Executor::ConsentRequired {
                auto_configure: true,
            },
            Executor::FullScopeDisabled {
                auto_configure: true,
            },
        ],
    );
    let client = f.client(SECURE_REDIRECT);
    let configured = f
        .configured(client.clone(), UpdaterContext::InitialAccessToken)
        .await
        .unwrap();
    let settings = configured.oidc().unwrap();
    assert!(settings.require_par && settings.require_dpop);
    assert!(configured.consent_required && !configured.full_scope_allowed);

    let untouched = f
        .configured(client.clone(), UpdaterContext::Administrator)
        .await
        .unwrap();
    assert_eq!(untouched, client);
}

#[tokio::test]
async fn refusing_executors_keep_clients_out() {
    let f = Fixture::new().await.with(
        vec![Condition::ClientAccessType {
            types: [AccessType::Public].into(),
        }],
        vec![
            Executor::ConfidentialClient,
            Executor::SecureClientUris {
                allow_loopback: true,
            },
        ],
    );
    let public = f.client(SECURE_REDIRECT);
    assert!(matches!(
        reason(f.configured(public, UpdaterContext::Administrator).await),
        Reason::InvalidClientMetadata(_)
    ));

    let f = Fixture::new().await.with(
        vec![Condition::AnyClient],
        vec![Executor::SecureClientUris {
            allow_loopback: true,
        }],
    );
    for (redirect, allowed) in [
        (SECURE_REDIRECT, true),
        (LOOPBACK_REDIRECT, true),
        (PLAIN_REDIRECT, false),
    ] {
        let outcome = f
            .configured(f.client(redirect), UpdaterContext::Anonymous)
            .await;
        assert_eq!(outcome.is_ok(), allowed, "{redirect}");
    }
}

#[tokio::test]
async fn requests_are_checked_where_policies_select_them() {
    let f = Fixture::new().await.with(
        vec![Condition::AnyClient],
        vec![
            Executor::Pkce {
                auto_configure: false,
            },
            Executor::PushedRequests {
                auto_configure: false,
            },
        ],
    );
    let client = f.client(SECURE_REDIRECT);
    let request = AuthorizationRequest::openid_connect(Url::parse(SECURE_REDIRECT).unwrap());
    assert_eq!(
        reason(
            f.enforce(PolicyEvent::Authorize {
                client: &client,
                request: &request,
                pushed: true,
                form: RequestForm::Parameters,
            })
            .await
        ),
        Reason::PolicyViolation(refusal::PKCE)
    );
    let with_pkce = request.with_oidc(|oidc| OidcRequest {
        code_challenge: Some(CHALLENGE.to_owned()),
        ..oidc
    });
    assert_eq!(
        reason(
            f.enforce(PolicyEvent::Authorize {
                client: &client,
                request: &with_pkce,
                pushed: false,
                form: RequestForm::Parameters,
            })
            .await
        ),
        Reason::PolicyViolation(refusal::PUSHED)
    );
    assert!(
        f.enforce(PolicyEvent::Authorize {
            client: &client,
            request: &with_pkce,
            pushed: true,
            form: RequestForm::Parameters,
        })
        .await
        .is_ok()
    );
}

#[tokio::test]
async fn token_requests_are_checked_by_grant() {
    let f = Fixture::new().await.with(
        vec![Condition::GrantType {
            grant_types: [GrantType::ClientCredentials].into(),
        }],
        vec![Executor::Dpop {
            auto_configure: false,
        }],
    );
    let client = f.client(SECURE_REDIRECT);
    let token = |grant, dpop| PolicyEvent::Token {
        client: &client,
        grant,
        dpop,
        certificate: false,
        resources: false,
    };
    assert_eq!(
        reason(f.enforce(token(GrantType::ClientCredentials, false)).await),
        Reason::PolicyViolation(refusal::DPOP)
    );
    assert!(
        f.enforce(token(GrantType::ClientCredentials, true))
            .await
            .is_ok()
    );
    assert!(
        f.enforce(token(GrantType::RefreshToken, false))
            .await
            .is_ok()
    );

    let disabled = Fixture {
        realm: Realm {
            client_policies: ClientPolicies {
                policies: f
                    .realm
                    .client_policies
                    .policies
                    .iter()
                    .cloned()
                    .map(|policy| ClientPolicy {
                        state: PolicyState::Disabled,
                        ..policy
                    })
                    .collect(),
                ..f.realm.client_policies.clone()
            },
            ..f.realm.clone()
        },
        ..f
    };
    assert!(
        disabled
            .enforce(token(GrantType::ClientCredentials, false))
            .await
            .is_ok()
    );
}

/// The fixture with one policy applying the built-in profile `profile` where `conditions`
/// select.
fn built_in(f: Fixture, conditions: Vec<Condition>, profile: &str) -> Fixture {
    Fixture {
        realm: Realm {
            client_policies: ClientPolicies {
                profiles: Vec::new(),
                policies: vec![ClientPolicy {
                    name: POLICY.parse().unwrap(),
                    description: None,
                    state: PolicyState::Enabled,
                    conditions,
                    profiles: vec![profile.parse().unwrap()],
                }],
            },
            ..f.realm
        },
        ..f
    }
}

#[tokio::test]
async fn built_in_profiles_apply_by_name() {
    let f = built_in(
        Fixture::new().await,
        vec![Condition::ClientAccessType {
            types: [AccessType::Public].into(),
        }],
        client_profile::OAUTH_2_1_PUBLIC,
    );
    let configured = f
        .configured(f.client(LOOPBACK_REDIRECT), UpdaterContext::Administrator)
        .await
        .unwrap();
    let settings = configured.oidc().unwrap();
    assert!(settings.require_pkce && settings.require_dpop);
    assert!(
        f.configured(f.client(PLAIN_REDIRECT), UpdaterContext::Administrator)
            .await
            .is_err()
    );

    let f = built_in(
        Fixture::new().await,
        vec![Condition::AnyClient],
        client_profile::FAPI_2_DPOP_SECURITY,
    );
    let keys = JwksSource::Inline(serde_json::to_string(&JwkSet::default()).unwrap());
    let confidential = f
        .client(SECURE_REDIRECT)
        .with_authentication(ClientAuthentication::PrivateKeyJwt(keys));
    let configured = f
        .configured(confidential, UpdaterContext::Administrator)
        .await
        .unwrap();
    let settings = configured.oidc().unwrap();
    assert!(settings.require_par && settings.require_dpop && settings.require_pkce);
    assert_eq!(
        settings.signature_algorithm,
        Some(SignatureAlgorithm::Ps256)
    );
    assert!(configured.consent_required && !configured.full_scope_allowed);
    assert!(
        f.configured(f.client(SECURE_REDIRECT), UpdaterContext::Administrator)
            .await
            .is_err()
    );
}

#[tokio::test]
async fn holder_of_key_binds_tokens_to_certificates() {
    let f = Fixture::new().await.with(
        vec![Condition::AnyClient],
        vec![Executor::HolderOfKey {
            auto_configure: true,
        }],
    );
    let configured = f
        .configured(f.client(SECURE_REDIRECT), UpdaterContext::Administrator)
        .await
        .unwrap();
    assert_eq!(
        configured.oidc().unwrap().certificate_binding,
        CertificateBinding::Required
    );
    let manual = Fixture::new().await.with(
        vec![Condition::AnyClient],
        vec![Executor::HolderOfKey {
            auto_configure: false,
        }],
    );
    assert_eq!(
        reason(
            manual
                .configured(
                    manual.client(SECURE_REDIRECT),
                    UpdaterContext::Administrator
                )
                .await
        ),
        Reason::InvalidClientMetadata(refusal::HOLDER_OF_KEY.to_owned())
    );
    let token = |grant, certificate| PolicyEvent::Token {
        client: &configured,
        grant,
        dpop: false,
        certificate,
        resources: false,
    };
    for grant in [GrantType::AuthorizationCode, GrantType::RefreshToken] {
        assert_eq!(
            reason(f.enforce(token(grant, false)).await),
            Reason::PolicyViolation(refusal::HOLDER_OF_KEY)
        );
        assert!(f.enforce(token(grant, true)).await.is_ok());
    }
}

#[tokio::test]
async fn the_mutual_tls_profiles_bind_tokens_to_certificates() {
    let identity =
        ClientAuthentication::TlsClientAuth(CertificateIdentity::SanDns("app.example".to_owned()));
    for profile in [
        client_profile::FAPI_2_SECURITY,
        client_profile::FAPI_2_MESSAGE_SIGNING,
        client_profile::OAUTH_2_1_CONFIDENTIAL,
    ] {
        let f = built_in(Fixture::new().await, vec![Condition::AnyClient], profile);
        let client = f
            .client(SECURE_REDIRECT)
            .with_authentication(identity.clone());
        let configured = f
            .configured(client, UpdaterContext::Administrator)
            .await
            .unwrap_or_else(|err| panic!("{profile}: {err}"));
        let settings = configured.oidc().unwrap();
        assert_eq!(
            settings.certificate_binding,
            CertificateBinding::Required,
            "{profile}"
        );
        assert!(settings.require_pkce && !settings.require_dpop, "{profile}");
        assert_eq!(
            reason(
                f.enforce(PolicyEvent::Token {
                    client: &configured,
                    grant: GrantType::AuthorizationCode,
                    dpop: false,
                    certificate: false,
                    resources: false,
                })
                .await
            ),
            Reason::PolicyViolation(refusal::HOLDER_OF_KEY),
            "{profile}"
        );
    }
    let f = built_in(
        Fixture::new().await,
        vec![Condition::AnyClient],
        client_profile::FAPI_2_MESSAGE_SIGNING,
    );
    let signing = f
        .configured(
            f.client(SECURE_REDIRECT).with_authentication(identity),
            UpdaterContext::Administrator,
        )
        .await
        .unwrap();
    assert_eq!(
        signing.oidc().unwrap().request_objects.requirement,
        RequestObjectRequirement::Required
    );
}

const PREMIUM: &str = "premium";

#[tokio::test]
async fn client_roles_select_clients_holding_them() {
    let f = Fixture::new().await.with(
        vec![Condition::ClientRoles {
            roles: [PREMIUM.parse().unwrap()].into(),
        }],
        vec![Executor::Dpop {
            auto_configure: false,
        }],
    );
    let premium = f.client(SECURE_REDIRECT);
    let plain = Client::new(
        ClientId::generate(),
        f.realm.context(),
        PROFILE.parse().unwrap(),
    );
    let tx = f.store.begin(f.tenant.context()).await.unwrap();
    let premium = tx.clients().create(premium).await.unwrap();
    let plain = tx.clients().create(plain).await.unwrap();
    tx.roles()
        .create(Role::client_role(
            RoleId::generate(),
            f.realm.context(),
            premium.id,
            PREMIUM.parse().unwrap(),
        ))
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let token = |client| PolicyEvent::Token {
        client,
        grant: GrantType::ClientCredentials,
        dpop: false,
        certificate: false,
        resources: false,
    };
    assert_eq!(
        reason(f.enforce(token(&premium)).await),
        Reason::PolicyViolation(refusal::DPOP)
    );
    assert!(f.enforce(token(&plain)).await.is_ok());
}

#[tokio::test]
async fn pushed_and_signed_responses_are_checked() {
    let f = Fixture::new().await.with(
        vec![Condition::AnyClient],
        vec![
            Executor::Pkce {
                auto_configure: false,
            },
            Executor::SignedResponses,
        ],
    );
    let client = f.client(SECURE_REDIRECT);
    let request = AuthorizationRequest::openid_connect(Url::parse(SECURE_REDIRECT).unwrap());
    assert_eq!(
        reason(
            f.enforce(PolicyEvent::PushedRequest {
                client: &client,
                request: &request,
                form: RequestForm::Parameters,
            })
            .await
        ),
        Reason::PolicyViolation(refusal::PKCE)
    );
    let unsigned = request.with_oidc(|oidc| OidcRequest {
        code_challenge: Some(CHALLENGE.to_owned()),
        ..oidc
    });
    assert_eq!(
        reason(
            f.enforce(PolicyEvent::PushedRequest {
                client: &client,
                request: &unsigned,
                form: RequestForm::Parameters,
            })
            .await
        ),
        Reason::PolicyViolation(refusal::SIGNED_RESPONSES)
    );
    let signed = unsigned.clone().with_oidc(|oidc| OidcRequest {
        response_jwt: Some(ResponseSigning {
            audience: client.client_id.clone(),
            algorithm: None,
        }),
        ..oidc
    });
    assert!(
        f.enforce(PolicyEvent::Authorize {
            client: &client,
            request: &signed,
            pushed: true,
            form: RequestForm::Parameters,
        })
        .await
        .is_ok()
    );
}

const GOLD: &str = "gold";
const SILVER: &str = "silver";
const FRONTCHANNEL: &str = "https://app.example/logout";

#[tokio::test]
async fn acr_conditions_select_requests_asking_for_them() {
    let f = Fixture::new().await.with(
        vec![Condition::Acr {
            values: [GOLD.parse().unwrap()].into(),
        }],
        vec![Executor::PushedRequests {
            auto_configure: false,
        }],
    );
    let client = f.client(SECURE_REDIRECT);
    let asking = |acr: &str| AuthorizationRequest {
        acr: RequestedAcr::voluntary(vec![acr.parse().unwrap()]),
        ..AuthorizationRequest::openid_connect(Url::parse(SECURE_REDIRECT).unwrap())
    };
    let authorize = |request| PolicyEvent::Authorize {
        client: &client,
        request,
        pushed: false,
        form: RequestForm::Parameters,
    };
    let gold = asking(GOLD);
    let silver = asking(SILVER);
    assert_eq!(
        reason(f.enforce(authorize(&gold)).await),
        Reason::PolicyViolation(refusal::PUSHED)
    );
    assert!(f.enforce(authorize(&silver)).await.is_ok());
}

#[tokio::test]
async fn secure_logout_refuses_front_channel_logout() {
    for (allowed, accepted) in [(false, false), (true, true)] {
        let f = Fixture::new().await.with(
            vec![Condition::AnyClient],
            vec![Executor::SecureLogout {
                allow_frontchannel: allowed,
            }],
        );
        let client = f.client(SECURE_REDIRECT);
        let with_frontchannel = client.clone().with_oidc(OidcSettings {
            frontchannel_logout_url: Some(Url::parse(FRONTCHANNEL).unwrap()),
            ..client.oidc().unwrap().clone()
        });
        let outcome = f
            .configured(with_frontchannel.clone(), UpdaterContext::Administrator)
            .await;
        assert_eq!(outcome.is_ok(), accepted);
        assert!(
            f.configured(client, UpdaterContext::Administrator)
                .await
                .is_ok()
        );
        let logout = PolicyEvent::Logout {
            client: &with_frontchannel,
            redirect: None,
        };
        assert_eq!(f.enforce(logout).await.is_ok(), accepted);
    }
}

#[tokio::test]
async fn secure_client_uris_cover_every_uri_of_the_client() {
    let f = Fixture::new().await.with(
        vec![Condition::AnyClient],
        vec![
            Executor::SecureClientUris {
                allow_loopback: false,
            },
            Executor::ConfidentialClient,
        ],
    );
    let client = f.client(SECURE_REDIRECT);
    let settings = client.oidc().unwrap().clone();
    let plain = || Url::parse(PLAIN_REDIRECT).unwrap();
    let with = |settings: OidcSettings| client.clone().with_oidc(settings);
    let insecure = [
        Client {
            home_url: Some(plain()),
            ..client.clone()
        },
        client
            .clone()
            .with_authentication(ClientAuthentication::PrivateKeyJwt(
                JwksSource::Url(plain()),
            )),
        with(OidcSettings {
            post_logout_redirect_uris: [plain()].into(),
            ..settings.clone()
        }),
        with(OidcSettings {
            backchannel_logout: Some(BackchannelLogout {
                url: plain(),
                session_required: true,
                revoke_offline_sessions: false,
            }),
            ..settings.clone()
        }),
        with(OidcSettings {
            ciba: ClientCiba {
                delivery_mode: None,
                notification_endpoint: Some(plain()),
            },
            ..settings.clone()
        }),
        with(OidcSettings {
            web_origins: WebOrigins::Listed([WebOrigin::of(&plain()).unwrap()].into()),
            ..settings.clone()
        }),
        with(OidcSettings {
            encryption: ClientEncryption {
                keys: Some(JwksSource::Url(plain())),
                ..ClientEncryption::default()
            },
            ..settings.clone()
        }),
    ];
    for client in insecure {
        assert_eq!(
            reason(f.configured(client, UpdaterContext::Administrator).await),
            Reason::InvalidClientMetadata(refusal::CLIENT_URIS.to_owned())
        );
    }

    let secure = Url::parse(SECURE_REDIRECT).unwrap();
    let insecure = plain();
    let logout = |redirect| PolicyEvent::Logout {
        client: &client,
        redirect,
    };
    assert_eq!(
        reason(f.enforce(logout(Some(&insecure))).await),
        Reason::PolicyViolation(refusal::CLIENT_URIS)
    );
    assert!(f.enforce(logout(Some(&secure))).await.is_ok());
    assert!(f.enforce(logout(None)).await.is_ok());
}

#[tokio::test]
async fn secret_rotation_expires_and_renews_secrets() {
    let f = Fixture::new().await.with(
        vec![Condition::AnyClient],
        vec![Executor::SecretRotation {
            lifespan: days(30),
            grace_period: days(2),
            renewal_window: days(10),
        }],
    );
    let start = Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap();
    let day = |n| start + TimeDelta::days(n);
    let issued = hash_secret(ISSUED_SECRET);
    let fresh = hash_secret(FRESH_SECRET);
    let stored = |hash: &SecretHash, expires_at: Option<Timestamp>| StoredSecret {
        hash: hash.clone(),
        expires_at,
    };
    let secret = |client: &Client| match &client.authentication {
        ClientAuthentication::ClientSecret(secret) => secret.clone(),
        _ => panic!("expected secret authentication"),
    };
    let set_up = async |client: Client, context, now| {
        f.set_up(
            client,
            Setup {
                context,
                now,
                fresh_secret: &fresh,
            },
        )
        .await
        .unwrap()
    };
    let client = f
        .client(SECURE_REDIRECT)
        .with_authentication(ClientAuthentication::ClientSecret(ClientSecret::new(
            stored(&issued, None),
        )));

    let expiring = set_up(client, UpdaterContext::Administrator, day(0)).await;
    assert_eq!(
        secret(&expiring),
        ClientSecret::new(stored(&issued, Some(day(30))))
    );
    let administered = set_up(expiring.clone(), UpdaterContext::Administrator, day(25)).await;
    assert_eq!(administered, expiring);

    let renewed = set_up(
        expiring.clone(),
        UpdaterContext::RegistrationAccessToken,
        day(25),
    )
    .await;
    assert_eq!(
        secret(&renewed),
        ClientSecret {
            current: stored(&fresh, Some(day(55))),
            previous: Some(stored(&issued, Some(day(27)))),
        }
    );
    let early = set_up(
        expiring.clone(),
        UpdaterContext::RegistrationAccessToken,
        day(15),
    )
    .await;
    assert_eq!(early, expiring);

    let replaced = set_up(expiring, UpdaterContext::Administrator, day(31)).await;
    assert_eq!(
        secret(&replaced),
        ClientSecret::new(stored(&fresh, Some(day(61))))
    );

    let public = f.client(SECURE_REDIRECT);
    assert_eq!(
        set_up(public.clone(), UpdaterContext::Administrator, day(0)).await,
        public
    );
}

#[tokio::test]
async fn revocations_prove_their_binding_but_stay_open_to_every_client() {
    let f = Fixture::new().await.with(
        vec![Condition::AnyClient],
        vec![
            Executor::HolderOfKey {
                auto_configure: false,
            },
            Executor::ConfidentialClient,
            Executor::SecureLogout {
                allow_frontchannel: false,
            },
        ],
    );
    let client = f.client(SECURE_REDIRECT);
    let public = client.clone().with_oidc(OidcSettings {
        frontchannel_logout_url: Some(Url::parse(FRONTCHANNEL).unwrap()),
        ..client.oidc().unwrap().clone()
    });
    let revocation = |certificate| PolicyEvent::Revocation {
        client: &public,
        dpop: false,
        certificate,
    };
    assert_eq!(
        reason(f.enforce(revocation(false)).await),
        Reason::PolicyViolation(refusal::HOLDER_OF_KEY)
    );
    assert!(f.enforce(revocation(true)).await.is_ok());
}

#[tokio::test]
async fn encryption_algorithms_keep_clients_to_the_allowed_ones() {
    let gcm = JweAlgorithms {
        key_management: KeyManagementAlgorithm::RsaOaep256,
        content: ContentEncryptionAlgorithm::A256Gcm,
    };
    let f = Fixture::new().await.with(
        vec![Condition::AnyClient],
        vec![Executor::EncryptionAlgorithms {
            key_management: [KeyManagementAlgorithm::RsaOaep256].into(),
            content: [ContentEncryptionAlgorithm::A256Gcm].into(),
            auto_configure: true,
        }],
    );
    let encrypting = |id_token| {
        let client = f.client(SECURE_REDIRECT);
        let settings = client.oidc().unwrap().clone();
        client.with_oidc(OidcSettings {
            encryption: ClientEncryption {
                id_token,
                ..ClientEncryption::default()
            },
            ..settings
        })
    };
    let configured = f
        .configured(encrypting(Some(gcm)), UpdaterContext::Administrator)
        .await
        .unwrap();
    assert_eq!(
        configured.oidc().unwrap().request_objects.encryption,
        Some(gcm),
        "request objects take the allowed algorithms"
    );
    let cbc = JweAlgorithms {
        content: ContentEncryptionAlgorithm::A128CbcHs256,
        ..gcm
    };
    assert_eq!(
        reason(
            f.configured(encrypting(Some(cbc)), UpdaterContext::Administrator)
                .await
        ),
        Reason::InvalidClientMetadata(refusal::ENCRYPTION.to_owned())
    );
}

#[tokio::test]
async fn request_object_policies_refuse_plain_requests_of_clients_stored_before_them() {
    let f = Fixture::new().await.with(
        vec![Condition::AnyClient],
        vec![Executor::RequestObjects {
            auto_configure: false,
        }],
    );
    let client = f.client(SECURE_REDIRECT);
    let request = AuthorizationRequest::openid_connect(Url::parse(SECURE_REDIRECT).unwrap());
    let authorize = |form| PolicyEvent::Authorize {
        client: &client,
        request: &request,
        pushed: false,
        form,
    };
    let pushing = |form| PolicyEvent::PushedRequest {
        client: &client,
        request: &request,
        form,
    };
    assert_eq!(
        reason(f.enforce(authorize(RequestForm::Parameters)).await),
        Reason::PolicyViolation(refusal::REQUEST_OBJECTS)
    );
    assert_eq!(
        reason(f.enforce(pushing(RequestForm::Parameters)).await),
        Reason::PolicyViolation(refusal::REQUEST_OBJECTS)
    );
    assert!(
        f.enforce(authorize(RequestForm::SignedObject))
            .await
            .is_ok()
    );
    assert!(f.enforce(pushing(RequestForm::SignedObject)).await.is_ok());
}
