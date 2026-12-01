use crate::common::complete_profile;
use std::collections::BTreeSet;
use std::sync::Arc;

use chrono::Utc;
use kc_authn::vocabulary::field;
use kc_authn::{Form, FormError, Page};
use kc_broker::testkit::{FakeClientCheck, FakeIdp};
use kc_broker::{Broker, Connectors, OidcConnector, with_first_login_steps};
use kc_core::{FieldErrorKind, default_keys, provision_tenant};
use kc_crypto::{KeyRing, PasswordHashing, s256_challenge};
use kc_login::{Browser, Login, LoginService, Navigation, Outcome};
use kc_model::realm::{EventSettings, LoginEventStorage};
use kc_model::vocabulary::authenticator::{self as auth, config};
use kc_model::vocabulary::config_value::TRUE;
use kc_model::vocabulary::{attribute, flow};
use kc_model::{
    Alias, AuthenticationFlow, Client, ClientId, Credential, CredentialData, CredentialId,
    EventKind, FederatedIdentity, FlowStep, GrantType, IdentityProvider, IdentityProviderId,
    IdentityProviderLink, MembershipType, OidcProviderConfig, OidcSettings, Organization,
    OrganizationDomain, OrganizationId, ProviderClientAuthentication, Quotas, Realm, RealmContext,
    RealmId, Secret, StepAction, StringMap, SubFlow, Tenant, TenantId, User, UserId,
};
use kc_oidc::authorize::AuthorizationResponse;
use kc_oidc::vocabulary::{param, pkce, response_type};
use kc_oidc::{Issuer, KeySource, Params, StoredKeys};
use kc_storage::{LoginEventQuery, Store, TenantTransaction};
use kc_storage_memory::MemoryStore;
use serde_json::json;
use url::Url;

const ISSUER: &str = "https://auth.example/realms/main";
const UPSTREAM: &str = "https://upstream.example";
const ALIAS: &str = "corp";
const ORGANIZATION_DETAIL: &str = "org_id";
const CLIENT_ID: &str = "main-realm";
const CLIENT_SECRET: &str = "upstream-secret";
const REDIRECT_URI: &str = "https://app.example/cb";
const PASSWORD: &str = "correct horse battery staple";
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const JANE: &str = "jane";
const JANE_DOMAIN: &str = "globex.example";
const ACME: &str = "acme";
const MAX_EMAIL: &str = "max@acme.example";
const NOBODY: &str = "nobody";
const HOME_PROVIDER: &str = "home_idp";
const JANE_SUBJECT: &str = "u-jane";
const ACME_SCOPE: &str = "openid organization:acme";
const ANN_SUBJECT: &str = "u-ann";
const ANN: &str = "ann";
const ANN_EMAIL: &str = "ann@elsewhere.example";
const ANN_ACME_EMAIL: &str = "ann@acme.example";
const ANN_GIVEN_NAME: &str = "Ann";
const ANN_FAMILY_NAME: &str = "Lee";

struct Fixture {
    store: MemoryStore,
    tenant: Tenant,
    realm: Realm,
    acme: OrganizationId,
    idp: FakeIdp,
    service: LoginService,
}

#[derive(Default, Clone)]
struct Jar {
    binding: Option<Secret>,
}

impl Jar {
    fn absorb(self, login: &Login) -> Self {
        Self {
            binding: login.cookies.binding.clone().or(self.binding),
        }
    }
}

impl Fixture {
    /// A realm with organizations; the provider `corp`; Acme, whose verified domain
    /// `acme.example` redirects to `corp` and whose `corp` users become managed members; jane
    /// with a password and no organization; sam, without a password, linked to `corp`.
    async fn new() -> Self {
        let idp = upstream();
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
        let realm = tx
            .realms()
            .update(Realm {
                organizations_enabled: true,
                events: EventSettings {
                    login_events: Some(LoginEventStorage::default()),
                    ..realm.events.clone()
                },
                ..realm
            })
            .await
            .unwrap();
        let ctx = realm.context();
        let client = realm.defaults.client_scopes.iter().fold(
            Client::new(ClientId::generate(), ctx, "spa".parse().unwrap()).with_oidc(
                OidcSettings {
                    grant_types: [GrantType::AuthorizationCode].into(),
                    redirect_uris: BTreeSet::from([Url::parse(REDIRECT_URI).unwrap()]),
                    ..OidcSettings::default()
                },
            ),
            |client, (id, binding)| client.with_scope(*id, *binding),
        );
        tx.clients().create(client).await.unwrap();
        let corp = tx.identity_providers().create(corp(ctx)).await.unwrap();
        let acme = tx.organizations().create(acme(ctx, corp.id)).await.unwrap();
        local_users(tx.as_ref(), ctx).await;
        tx.commit().await.unwrap();
        let broker = Broker::new(Connectors::new(Arc::new(OidcConnector::new(
            Arc::new(idp.http()),
            Arc::new(idp.jwks()),
        ))));
        Self {
            store,
            tenant,
            realm,
            acme: acme.id,
            idp,
            service: LoginService::new(
                kc_authn::FlowEngine::new(with_first_login_steps(kc_authn::builtin::built_in())),
                kc_authn::RequiredActions::built_in(),
            )
            .with_broker(broker),
        }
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
            user_agent: None,
            binding: jar.binding.as_ref(),
            identity: None,
            restart: None,
            locale: None,
            client_certificate: None,
            quotas: Quotas::default(),
            navigation: Navigation::default(),
        })
        .await;
        tx.commit().await.unwrap();
        result
    }

    async fn authorize(&self, scope: &str) -> Login {
        let challenge = s256_challenge(VERIFIER);
        let params = Params::parse(
            [
                (param::CLIENT_ID, "spa"),
                (param::RESPONSE_TYPE, response_type::CODE),
                (param::REDIRECT_URI, REDIRECT_URI),
                (param::SCOPE, scope),
                (param::CODE_CHALLENGE, &challenge),
                (param::CODE_CHALLENGE_METHOD, pkce::S256),
            ]
            .map(|(name, value)| (name.to_owned(), value.to_owned())),
        )
        .unwrap();
        self.with_browser(&Jar::default(), async |browser| {
            Box::pin(self.service.authorize(browser, &params))
                .await
                .unwrap()
        })
        .await
    }

    async fn submit(&self, jar: &Jar, login: &Login, fields: &[(&str, &str)]) -> Login {
        let Outcome::Page { session, .. } = &login.outcome else {
            panic!("a page was expected, got {:?}", login.outcome)
        };
        let form = Form::new(
            fields
                .iter()
                .map(|&(name, value)| (name.to_owned(), value.to_owned())),
        );
        Box::pin(self.with_browser(jar, async |browser| {
            Box::pin(self.service.answer(browser, *session, form))
                .await
                .unwrap()
        }))
        .await
    }

    /// Starts a login asking for `scope` and names `username` on the identity-first page.
    async fn named(&self, scope: &str, username: &str) -> (Jar, Login) {
        let started = self.authorize(scope).await;
        assert!(
            matches!(
                &started.outcome,
                Outcome::Page {
                    page: Page::Username { .. },
                    ..
                }
            ),
            "the identity-first page was expected, got {:?}",
            started.outcome
        );
        let jar = Jar::default().absorb(&started);
        let named = self
            .submit(&jar, &started, &[(field::USERNAME, username)])
            .await;
        (jar, named)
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

    /// The organizations of the stored `join_organization` events.
    async fn joined(&self) -> Vec<String> {
        let tx = self.store.begin(self.tenant.context()).await.unwrap();
        let events = tx
            .events()
            .login_events(
                self.realm.context(),
                &LoginEventQuery {
                    kinds: [EventKind::JoinOrganization].into(),
                    ..LoginEventQuery::default()
                },
                kc_storage::Page::ALL,
            )
            .await
            .unwrap();
        tx.rollback().await.unwrap();
        events
            .iter()
            .filter_map(|event| event.details.get(ORGANIZATION_DETAIL).cloned())
            .collect()
    }

    async fn membership(&self, username: &str) -> Option<MembershipType> {
        let tx = self.store.begin(self.tenant.context()).await.unwrap();
        let user = tx
            .users()
            .get_by_username(self.realm.context(), &username.parse().unwrap())
            .await
            .unwrap()?;
        let membership = tx
            .organizations()
            .membership(self.realm.context(), self.acme, user.id)
            .await
            .unwrap();
        tx.rollback().await.unwrap();
        membership.map(|member| member.membership_type)
    }
}

impl Fixture {
    /// Configures the organization step of the realm's browser flow with `entries`.
    async fn route_with(&self, entries: &[(&str, &str)]) {
        let config: StringMap = entries
            .iter()
            .map(|&(key, value)| (key.to_owned(), value.to_owned()))
            .collect();
        let tx = self.store.begin(self.tenant.context()).await.unwrap();
        let flows = tx.authentication_flows();
        let browser = flows
            .get_by_alias(self.realm.context(), &flow::BROWSER.parse().unwrap())
            .await
            .unwrap()
            .unwrap();
        flows
            .update(AuthenticationFlow {
                steps: configured(browser.steps.clone(), &config),
                ..browser
            })
            .await
            .unwrap();
        tx.commit().await.unwrap();
    }

    /// Changes the user `username` with `change`.
    async fn change_user(&self, username: &str, change: impl FnOnce(User) -> User) -> User {
        let tx = self.store.begin(self.tenant.context()).await.unwrap();
        let user = tx
            .users()
            .get_by_username(self.realm.context(), &username.parse().unwrap())
            .await
            .unwrap()
            .unwrap();
        let changed = tx.users().update(change(user)).await.unwrap();
        tx.commit().await.unwrap();
        changed
    }

    async fn join_acme(&self, user: UserId) {
        let tx = self.store.begin(self.tenant.context()).await.unwrap();
        tx.organizations()
            .add_member(
                self.realm.context(),
                self.acme,
                user,
                MembershipType::Unmanaged,
            )
            .await
            .unwrap();
        tx.commit().await.unwrap();
    }
}

/// `steps` with `config` on the organization step.
fn configured(steps: Vec<FlowStep>, config: &StringMap) -> Vec<FlowStep> {
    steps
        .into_iter()
        .map(|step| {
            let action = match step.action {
                StepAction::Authenticator { provider, .. }
                    if provider.as_str() == auth::ORGANIZATION =>
                {
                    StepAction::Authenticator {
                        provider,
                        config: Some(config.clone()),
                    }
                }
                StepAction::SubFlow(sub_flow) => StepAction::SubFlow(SubFlow {
                    steps: configured(sub_flow.steps, config),
                    ..sub_flow
                }),
                other @ StepAction::Authenticator { .. } => other,
            };
            FlowStep { action, ..step }
        })
        .collect()
}

fn on_password_page(login: &Login) -> bool {
    matches!(
        &login.outcome,
        Outcome::Page {
            page: Page::Login { .. },
            ..
        }
    )
}

fn upstream() -> FakeIdp {
    FakeIdp::new(
        UPSTREAM,
        CLIENT_ID,
        FakeClientCheck::Secret(Secret::new(CLIENT_SECRET)),
    )
    .with_user(json!({
        "sub": "u-max",
        "preferred_username": "max",
        "email": "max@acme.example",
        "email_verified": true,
        "name": "Max Mustermann",
    }))
    .with_user(json!({
        "sub": ANN_SUBJECT,
        "preferred_username": ANN,
        "email": ANN_EMAIL,
        "email_verified": true,
        "given_name": ANN_GIVEN_NAME,
        "family_name": ANN_FAMILY_NAME,
    }))
    .with_user(json!({
        "sub": "u-sam",
        "preferred_username": "sam",
        "email": "sam@elsewhere.example",
        "email_verified": true,
        "name": "Sam Smith",
    }))
}

fn corp(ctx: RealmContext) -> IdentityProvider {
    IdentityProvider::new(
        IdentityProviderId::generate(),
        ctx,
        ALIAS.parse().unwrap(),
        OidcProviderConfig::new(
            UPSTREAM,
            CLIENT_ID.parse().unwrap(),
            ProviderClientAuthentication::ClientSecretPost {
                secret: Secret::new(CLIENT_SECRET),
            },
        )
        .into(),
    )
}

/// Acme: `corp` users become managed members, and its verified domain redirects to `corp`.
fn acme(ctx: RealmContext, corp: IdentityProviderId) -> Organization {
    Organization::new(
        OrganizationId::generate(),
        ctx,
        "Acme",
        "acme".parse().unwrap(),
    )
    .with_identity_provider(
        corp,
        IdentityProviderLink {
            auto_membership: true,
            membership_type: MembershipType::Managed,
        },
    )
    .with_domain(
        "acme.example".parse().unwrap(),
        OrganizationDomain {
            verified: true,
            identity_provider: Some(corp),
            auto_redirect: true,
        },
    )
}

/// jane with a password and no organization; sam without a password, linked to `corp`.
async fn local_users(tx: &dyn TenantTransaction, ctx: RealmContext) {
    let now = Utc::now();
    let jane = tx
        .users()
        .create(complete_profile(
            User::new(UserId::generate(), ctx, "jane".parse().unwrap(), now)
                .with_email("jane@globex.example".parse().unwrap(), true),
        ))
        .await
        .unwrap();
    tx.credentials()
        .create(Credential::new(
            CredentialId::generate(),
            ctx,
            jane.id,
            CredentialData::Password(PasswordHashing::default().hash(PASSWORD).unwrap()),
            now,
        ))
        .await
        .unwrap();
    let sam = tx
        .users()
        .create(complete_profile(
            User::new(UserId::generate(), ctx, "sam".parse().unwrap(), now)
                .with_email("sam@elsewhere.example".parse().unwrap(), true),
        ))
        .await
        .unwrap();
    tx.federated_identities()
        .create(FederatedIdentity::new(
            ctx,
            sam.id,
            ALIAS.parse().unwrap(),
            "u-sam",
        ))
        .await
        .unwrap();
}

fn to_provider(login: &Login) -> &Url {
    match &login.outcome {
        Outcome::Redirect(location) if location.as_str().starts_with(UPSTREAM) => location,
        other => panic!("a redirect to the provider was expected, got {other:?}"),
    }
}

fn issued_code(login: &Login) -> bool {
    matches!(
        &login.outcome,
        Outcome::Respond(AuthorizationResponse::Redirect(url))
            if url.query_pairs().any(|(name, _)| name == param::CODE)
    )
}

#[tokio::test]
async fn addresses_of_a_redirecting_domain_sign_in_at_the_organization_and_join_it() {
    let f = Fixture::new().await;
    let (jar, named) = f.named("openid", "max@acme.example").await;
    let answer = f.idp.sign_in(to_provider(&named), "u-max").await;
    let done = f.callback(&jar, &answer).await;
    assert!(issued_code(&done), "got {:?}", done.outcome);
    assert_eq!(f.membership("max").await, Some(MembershipType::Managed));
    assert_eq!(f.joined().await, [f.acme.to_string()]);
}

#[tokio::test]
async fn addresses_outside_the_domains_bound_to_the_provider_are_reviewed() {
    let f = Fixture::new().await;
    let (jar, named) = f.named("openid", "max@acme.example").await;
    let answer = f.idp.sign_in(to_provider(&named), ANN_SUBJECT).await;
    let asked = f.callback(&jar, &answer).await;
    assert!(
        matches!(
            &asked.outcome,
            Outcome::Page {
                page: Page::ReviewProfile { errors, .. },
                ..
            } if errors.is_empty()
        ),
        "the profile page expected, got {:?}",
        asked.outcome
    );
    let profile = |email| {
        [
            (attribute::USERNAME, ANN),
            (attribute::EMAIL, email),
            (attribute::FIRST_NAME, ANN_GIVEN_NAME),
            (attribute::LAST_NAME, ANN_FAMILY_NAME),
        ]
    };

    let outside = f.submit(&jar, &asked, &profile(ANN_EMAIL)).await;
    let Outcome::Page {
        page: Page::ReviewProfile { errors, .. },
        ..
    } = &outside.outcome
    else {
        panic!("the profile page expected, got {:?}", outside.outcome)
    };
    assert!(
        matches!(
            errors.as_slice(),
            [FormError::Attribute(error)]
                if error.attribute() == attribute::EMAIL
                    && *error.kind() == FieldErrorKind::OrganizationDomain
        ),
        "{errors:?}"
    );
    let inside = f.submit(&jar, &outside, &profile(ANN_ACME_EMAIL)).await;
    assert!(issued_code(&inside), "got {:?}", inside.outcome);
    assert_eq!(f.membership(ANN).await, Some(MembershipType::Managed));
}

#[tokio::test]
async fn others_go_on_to_their_password_with_their_name_filled_in() {
    let f = Fixture::new().await;
    let (jar, named) = f.named("openid", "jane").await;
    let Outcome::Page {
        page: Page::Login { username, .. },
        ..
    } = &named.outcome
    else {
        panic!("the password page was expected, got {:?}", named.outcome)
    };
    assert_eq!(username.as_deref(), Some("jane"));
    let signed_in = f
        .submit(
            &jar,
            &named,
            &[(field::USERNAME, "jane"), (field::PASSWORD, PASSWORD)],
        )
        .await;
    assert!(issued_code(&signed_in), "got {:?}", signed_in.outcome);
    assert_eq!(f.membership("jane").await, None);
}

#[tokio::test]
async fn accounts_without_a_password_go_to_the_provider_of_their_organization() {
    let f = Fixture::new().await;
    let (_, unknown_organization) = f.named("openid", "sam").await;
    assert!(
        matches!(
            &unknown_organization.outcome,
            Outcome::Page {
                page: Page::Login { .. },
                ..
            }
        ),
        "no organization, no routing: got {:?}",
        unknown_organization.outcome
    );
    let (_, named) = f.named("openid organization:acme", "sam").await;
    to_provider(&named);

    let tx = f.store.begin(f.tenant.context()).await.unwrap();
    let sam = tx
        .users()
        .get_by_username(f.realm.context(), &"sam".parse().unwrap())
        .await
        .unwrap()
        .unwrap();
    tx.organizations()
        .add_member(f.realm.context(), f.acme, sam.id, MembershipType::Unmanaged)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let (_, member) = f.named("openid", "sam").await;
    to_provider(&member);
}

#[tokio::test]
async fn pages_after_identity_first_login_name_the_organization_it_found() {
    let f = Fixture::new().await;
    let (_, outsider) = f.named("openid", JANE).await;
    assert_eq!(outsider.organization, None);

    let tx = f.store.begin(f.tenant.context()).await.unwrap();
    let jane = tx
        .users()
        .get_by_username(f.realm.context(), &JANE.parse().unwrap())
        .await
        .unwrap()
        .unwrap();
    tx.organizations()
        .add_member(
            f.realm.context(),
            f.acme,
            jane.id,
            MembershipType::Unmanaged,
        )
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let (_, member) = f.named("openid", JANE).await;
    assert!(
        matches!(
            &member.outcome,
            Outcome::Page {
                page: Page::Login { .. },
                ..
            }
        ),
        "jane signs in with her password: got {:?}",
        member.outcome
    );
    assert_eq!(member.organization, Some(ACME.parse().unwrap()));
}

#[tokio::test]
async fn excluded_users_and_unverified_domains_are_not_routed() {
    let f = Fixture::new().await;
    f.route_with(&[(config::EXCLUDED_USERS, MAX_EMAIL)]).await;
    let (_, excluded) = f.named("openid", MAX_EMAIL).await;
    assert!(on_password_page(&excluded), "got {:?}", excluded.outcome);

    let tx = f.store.begin(f.tenant.context()).await.unwrap();
    let globex = tx
        .organizations()
        .create(
            Organization::new(
                OrganizationId::generate(),
                f.realm.context(),
                "Globex",
                "globex".parse().unwrap(),
            )
            .with_domain(JANE_DOMAIN.parse().unwrap(), OrganizationDomain::default()),
        )
        .await
        .unwrap();
    tx.commit().await.unwrap();
    f.route_with(&[]).await;
    let (_, by_any_domain) = f.named("openid", JANE).await;
    assert_eq!(by_any_domain.organization, Some(globex.alias));
    f.route_with(&[(config::VERIFIED_DOMAINS_ONLY, TRUE)]).await;
    let (_, by_verified_domain) = f.named("openid", JANE).await;
    assert_eq!(by_verified_domain.organization, None);
}

#[tokio::test]
async fn users_follow_their_attribute_or_the_organizations_only_provider() {
    let f = Fixture::new().await;
    let (_, unrouted) = f.named(ACME_SCOPE, NOBODY).await;
    assert!(on_password_page(&unrouted), "got {:?}", unrouted.outcome);
    f.route_with(&[(config::ROUTE_SINGLE_PROVIDER, TRUE)]).await;
    let (_, single) = f.named(ACME_SCOPE, NOBODY).await;
    to_provider(&single);

    let jane = f
        .change_user(JANE, |jane| {
            jane.with_attribute(HOME_PROVIDER, [ALIAS.to_owned()])
        })
        .await;
    f.join_acme(jane.id).await;
    f.route_with(&[]).await;
    let (_, with_password) = f.named("openid", JANE).await;
    assert!(
        on_password_page(&with_password),
        "got {:?}",
        with_password.outcome
    );
    f.route_with(&[(config::HOME_PROVIDER_ATTRIBUTE, HOME_PROVIDER)])
        .await;
    let (_, named) = f.named("openid", JANE).await;
    to_provider(&named);

    let tx = f.store.begin(f.tenant.context()).await.unwrap();
    tx.federated_identities()
        .create(FederatedIdentity::new(
            f.realm.context(),
            jane.id,
            ALIAS.parse().unwrap(),
            JANE_SUBJECT,
        ))
        .await
        .unwrap();
    tx.commit().await.unwrap();
    f.route_with(&[]).await;
    let (_, linked) = f.named("openid", JANE).await;
    assert!(on_password_page(&linked), "got {:?}", linked.outcome);
    f.route_with(&[(config::ROUTE_LOCAL_USERS, TRUE)]).await;
    let (_, home) = f.named("openid", JANE).await;
    to_provider(&home);
}

#[tokio::test]
async fn existing_accounts_join_through_the_provider_as_unmanaged_members() {
    let f = Fixture::new().await;
    let (jar, named) = f.named("openid organization:acme", "sam").await;
    let answer = f.idp.sign_in(to_provider(&named), "u-sam").await;
    let done = f.callback(&jar, &answer).await;
    assert!(issued_code(&done), "got {:?}", done.outcome);
    assert_eq!(f.membership("sam").await, Some(MembershipType::Unmanaged));
}
