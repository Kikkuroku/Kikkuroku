use crate::common::complete_profile;
use std::collections::BTreeSet;
use std::sync::Arc;

use kc_authn::vocabulary::field;
use kc_authn::{Form, Message, Page};
use kc_core::{default_keys, provision_tenant};
use kc_crypto::{KeyRing, PasswordHashing, s256_challenge};
use kc_login::action::InvitationToken;
use kc_login::vocabulary::link;
use kc_login::{Browser, Login, LoginFlow, LoginService, Navigation, Outcome};
use kc_model::realm::{EventSettings, LoginEventStorage};
use kc_model::vocabulary::attribute;
use kc_model::{
    Client, ClientId, Credential, CredentialData, CredentialId, Email, EventKind, GrantType,
    InvitationTarget, LoginEvent, OidcSettings, Organization, OrganizationId,
    OrganizationInvitation, OrganizationInvitationId, Quotas, Realm, RealmId, Secret, Tenant,
    TenantId, TimeDelta, Timestamp, User, UserId,
};
use kc_oidc::vocabulary::{param, pkce, response_type};
use kc_oidc::{Issuer, KeySource, Params, StoredKeys};
use kc_storage::{LoginEventQuery, Page as StoragePage, Store};
use kc_storage_memory::MemoryStore;
use url::Url;

const ISSUER: &str = "https://idp.example/realms/main";
const REDIRECT_URI: &str = "https://app.example/cb";
const PASSWORD: &str = "correct horse battery staple";
const NEW_PASSWORD: &str = "Brand-New-Secret-99";
const JANE: &str = "jane@example.com";
const JOE: &str = "joe@elsewhere.example";
const NEWCOMER: &str = "newcomer@example.com";
const SQUATTED: &str = "someone@elsewhere.example";

struct Fixture {
    store: MemoryStore,
    tenant: Tenant,
    realm: Realm,
    client: Client,
    acme: Organization,
    service: LoginService,
}

/// What a browser keeps between requests.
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

impl Fixture {
    /// The realm with organizations, the client `spa`, the organization Acme, and the users
    /// jane (`jane@example.com`, verified) and joe (`joe@elsewhere.example`, not verified), both
    /// with [`PASSWORD`].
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
        let client = tx.clients().create(client).await.unwrap();
        let acme = tx
            .organizations()
            .create(Organization::new(
                OrganizationId::generate(),
                ctx,
                "Acme",
                "acme".parse().unwrap(),
            ))
            .await
            .unwrap();
        for (username, email, verified) in [("jane", JANE, true), ("joe", JOE, false)] {
            let user = complete_profile(
                User::new(UserId::generate(), ctx, username.parse().unwrap(), now)
                    .with_email(Email::parse(email).unwrap(), verified),
            );
            let user = tx.users().create(user).await.unwrap();
            tx.credentials()
                .create(Credential::new(
                    CredentialId::generate(),
                    ctx,
                    user.id,
                    CredentialData::Password(PasswordHashing::default().hash(PASSWORD).unwrap()),
                    now,
                ))
                .await
                .unwrap();
        }
        tx.commit().await.unwrap();
        Self {
            store,
            tenant,
            realm,
            client,
            acme,
            service: LoginService::new(
                kc_authn::FlowEngine::new(kc_authn::builtin::built_in()),
                kc_authn::RequiredActions::built_in(),
            ),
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

    /// An invitation of `email` into Acme that lasts `lifespan`, and its link.
    async fn invite(&self, email: &str, lifespan: TimeDelta) -> (OrganizationInvitation, Url) {
        let now = Timestamp::now();
        let tx = self.store.begin(self.tenant.context()).await.unwrap();
        let invitation = tx
            .organization_invitations()
            .create(OrganizationInvitation::new(
                OrganizationInvitationId::generate(),
                self.realm.context(),
                self.acme.id,
                Email::parse(email).unwrap(),
                InvitationTarget {
                    client_id: self.client.id,
                    redirect_uri: Url::parse(REDIRECT_URI).unwrap(),
                },
                now,
                now + lifespan,
            ))
            .await
            .unwrap();
        tx.commit().await.unwrap();
        let keys = self.keys().await;
        let issuer = Issuer {
            url: ISSUER,
            keys: &keys,
            now,
        };
        let link = InvitationToken::new(&issuer, &invitation, self.client.client_id.clone())
            .url(&issuer)
            .unwrap();
        (invitation, link)
    }

    async fn with_browser<T>(&self, jar: &Jar, run: impl AsyncFnOnce(Browser<'_>) -> T) -> T {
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
            restart: None,
            locale: None,
            client_certificate: None,
            quotas: &Quotas::default(),
            navigation: Navigation::default(),
            compensations: &kc_authn::Compensations::default(),
        })
        .await;
        tx.commit().await.unwrap();
        result
    }

    async fn open(&self, jar: &Jar, link: &Url) -> Login {
        let key = link
            .query_pairs()
            .find(|(name, _)| name == link::KEY)
            .map(|(_, value)| value.into_owned())
            .unwrap();
        Box::pin(self.with_browser(jar, async |browser| {
            self.service.open_link(browser, &key, false).await.unwrap()
        }))
        .await
    }

    async fn submit(&self, jar: &Jar, login: &Login, fields: &[(&str, &str)]) -> Login {
        let form = Form::new(
            fields
                .iter()
                .map(|&(name, value)| (name.to_owned(), value.to_owned())),
        );
        Box::pin(self.with_browser(jar, async |browser| {
            crate::common::post_page(&self.service, browser, login, form).await
        }))
        .await
    }

    async fn switch(&self, jar: &Jar, login: &Login, flow: LoginFlow) -> Login {
        let session = session_of(login);
        Box::pin(self.with_browser(jar, async |browser| {
            self.service.switch(browser, session, flow).await.unwrap()
        }))
        .await
    }

    async fn authorize(&self, jar: &Jar) -> Login {
        let challenge = s256_challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk");
        let params = Params::parse(
            [
                (param::CLIENT_ID, "spa"),
                (param::RESPONSE_TYPE, response_type::CODE),
                (param::REDIRECT_URI, REDIRECT_URI),
                (param::SCOPE, "openid"),
                (param::CODE_CHALLENGE, &challenge),
                (param::CODE_CHALLENGE_METHOD, pkce::S256),
            ]
            .map(|(name, value)| (name.to_owned(), value.to_owned())),
        )
        .unwrap();
        Box::pin(self.with_browser(jar, async |browser| {
            self.service.authorize(browser, &params).await.unwrap()
        }))
        .await
    }

    async fn user(&self, username: &str) -> User {
        let tx = self.store.begin(self.tenant.context()).await.unwrap();
        let user = tx
            .users()
            .get_by_username(self.realm.context(), &username.parse().unwrap())
            .await
            .unwrap()
            .unwrap();
        tx.rollback().await.unwrap();
        user
    }

    async fn has_user(&self, username: &str) -> bool {
        let tx = self.store.begin(self.tenant.context()).await.unwrap();
        let found = tx
            .users()
            .get_by_username(self.realm.context(), &username.parse().unwrap())
            .await
            .unwrap()
            .is_some();
        tx.rollback().await.unwrap();
        found
    }

    /// Lets accounts of the realm be without an e-mail address.
    async fn make_email_optional(&self) {
        let tx = self.store.begin(self.tenant.context()).await.unwrap();
        let realm = tx
            .realms()
            .get(self.realm.context())
            .await
            .unwrap()
            .unwrap();
        let attributes = realm
            .user_profile
            .attributes
            .iter()
            .cloned()
            .map(|definition| {
                if definition.name == attribute::EMAIL {
                    kc_model::realm::AttributeDefinition {
                        required: None,
                        ..definition
                    }
                } else {
                    definition
                }
            })
            .collect();
        let user_profile = kc_model::realm::UserProfileConfig {
            attributes,
            ..realm.user_profile.clone()
        };
        tx.realms()
            .update(Realm {
                user_profile,
                ..realm
            })
            .await
            .unwrap();
        tx.commit().await.unwrap();
    }

    async fn allow_registration(&self) {
        let tx = self.store.begin(self.tenant.context()).await.unwrap();
        let realm = tx
            .realms()
            .get(self.realm.context())
            .await
            .unwrap()
            .unwrap();
        let login = kc_model::realm::LoginSettings {
            user_registration: true,
            ..realm.login.clone()
        };
        tx.realms().update(Realm { login, ..realm }).await.unwrap();
        tx.commit().await.unwrap();
    }

    async fn is_member(&self, username: &str) -> bool {
        let user = self.user(username).await;
        let tx = self.store.begin(self.tenant.context()).await.unwrap();
        let member = tx
            .organizations()
            .membership(self.realm.context(), self.acme.id, user.id)
            .await
            .unwrap()
            .is_some();
        tx.rollback().await.unwrap();
        member
    }

    async fn invitation_exists(&self, invitation: &OrganizationInvitation) -> bool {
        let tx = self.store.begin(self.tenant.context()).await.unwrap();
        let found = tx
            .organization_invitations()
            .get(self.realm.context(), invitation.id)
            .await
            .unwrap()
            .is_some();
        tx.rollback().await.unwrap();
        found
    }

    async fn events(&self) -> Vec<LoginEvent> {
        let tx = self.store.begin(self.tenant.context()).await.unwrap();
        let events = tx
            .events()
            .login_events(
                self.realm.context(),
                &LoginEventQuery::default(),
                StoragePage::ALL,
            )
            .await
            .unwrap();
        tx.rollback().await.unwrap();
        events
    }
}

fn session_of(login: &Login) -> kc_model::AuthenticationSessionId {
    match &login.outcome {
        Outcome::Page { session, .. } => *session,
        other => panic!("a page was expected, got {other:?}"),
    }
}

fn page_of(login: &Login) -> &Page {
    match &login.outcome {
        Outcome::Page { page, .. } => page,
        other => panic!("a page was expected, got {other:?}"),
    }
}

fn asks_to_join(login: &Login) -> bool {
    page_of(login)
        == &Page::JoinOrganization {
            organization: "Acme".to_owned(),
        }
}

fn lands(login: &Login) -> bool {
    login.outcome == Outcome::Redirect(Url::parse(REDIRECT_URI).unwrap())
        && login.cookies.identity.is_some()
}

fn credentials(username: &'static str) -> [(&'static str, &'static str); 2] {
    [(field::USERNAME, username), (field::PASSWORD, PASSWORD)]
}

const ACCEPT: [(&str, &str); 1] = [(field::JOIN, field::JOIN_ACCEPT)];

#[tokio::test]
async fn new_invitees_register_join_and_land_signed_in() {
    let f = Fixture::new().await;
    let (invitation, link) = f.invite(NEWCOMER, TimeDelta::hours(12)).await;
    let opened = f.open(&Jar::default(), &link).await;
    let jar = Jar::default().absorb(&opened);
    let Page::Register { attributes, .. } = page_of(&opened) else {
        panic!(
            "the registration form was expected, got {:?}",
            opened.outcome
        )
    };
    let email = attributes
        .iter()
        .find(|field| field.name == attribute::EMAIL)
        .unwrap();
    assert_eq!(email.value.as_deref(), Some(NEWCOMER));

    let registered = f
        .submit(
            &jar,
            &opened,
            &[
                (attribute::USERNAME, "newcomer"),
                (attribute::EMAIL, NEWCOMER),
                (attribute::FIRST_NAME, "New"),
                (attribute::LAST_NAME, "Comer"),
                (field::PASSWORD, NEW_PASSWORD),
                (field::PASSWORD_CONFIRM, NEW_PASSWORD),
            ],
        )
        .await;
    assert!(asks_to_join(&registered), "got {:?}", registered.outcome);
    assert!(!f.is_member("newcomer").await, "not before accepting");

    let joined = f.submit(&jar, &registered, &ACCEPT).await;
    assert!(lands(&joined), "got {:?}", joined.outcome);
    assert!(f.is_member("newcomer").await);
    assert!(f.user("newcomer").await.email.unwrap().verified);
    assert!(!f.invitation_exists(&invitation).await);
    let kinds: Vec<EventKind> = f.events().await.iter().map(|event| event.kind).collect();
    assert!(kinds.contains(&EventKind::JoinOrganization), "{kinds:?}");
    assert!(kinds.contains(&EventKind::Register), "{kinds:?}");

    let again = f.open(&Jar::default(), &link).await;
    assert_eq!(again.outcome, Outcome::Error(Message::ExpiredLink));
}

#[tokio::test]
async fn existing_users_sign_in_and_join() {
    let f = Fixture::new().await;
    let (_, link) = f.invite(JANE, TimeDelta::hours(12)).await;
    let opened = f.open(&Jar::default(), &link).await;
    let jar = Jar::default().absorb(&opened);
    assert!(
        matches!(page_of(&opened), Page::Login { .. } | Page::Username { .. }),
        "got {:?}",
        opened.outcome
    );
    let signed_in = f.submit(&jar, &opened, &credentials("jane")).await;
    assert!(asks_to_join(&signed_in), "got {:?}", signed_in.outcome);
    let joined = f.submit(&jar, &signed_in, &ACCEPT).await;
    assert!(lands(&joined), "got {:?}", joined.outcome);
    assert!(f.is_member("jane").await);
}

#[tokio::test]
async fn signed_in_browsers_go_straight_to_joining() {
    let f = Fixture::new().await;
    let started = f.authorize(&Jar::default()).await;
    let jar = Jar::default().absorb(&started);
    let named = f.submit(&jar, &started, &[(field::USERNAME, "jane")]).await;
    let signed_in = f.submit(&jar, &named, &credentials("jane")).await;
    let jar = jar.absorb(&signed_in);
    assert!(jar.identity.is_some());

    let (_, link) = f.invite(JANE, TimeDelta::hours(12)).await;
    let opened = f.open(&jar, &link).await;
    assert!(asks_to_join(&opened), "got {:?}", opened.outcome);
    let joined = f.submit(&jar.absorb(&opened), &opened, &ACCEPT).await;
    assert!(lands(&joined), "got {:?}", joined.outcome);
}

#[tokio::test]
async fn only_the_invited_address_joins_also_after_switching_flows() {
    let f = Fixture::new().await;
    let (invitation, link) = f.invite(JANE, TimeDelta::hours(12)).await;
    let opened = f.open(&Jar::default(), &link).await;
    let jar = Jar::default().absorb(&opened);
    let joe = f.submit(&jar, &opened, &credentials("joe")).await;
    assert_eq!(
        joe.outcome,
        Outcome::Error(Message::InvitationForAnotherAddress)
    );
    assert!(!f.is_member("joe").await);
    assert!(f.invitation_exists(&invitation).await);

    let (_, link) = f.invite(NEWCOMER, TimeDelta::hours(12)).await;
    let registering = f.open(&Jar::default(), &link).await;
    let jar = Jar::default().absorb(&registering);
    let signing_in = f.switch(&jar, &registering, LoginFlow::Browser).await;
    assert!(
        matches!(
            page_of(&signing_in),
            Page::Login { .. } | Page::Username { .. }
        ),
        "got {:?}",
        signing_in.outcome
    );
    let jane = f.submit(&jar, &signing_in, &credentials("jane")).await;
    assert_eq!(
        jane.outcome,
        Outcome::Error(Message::InvitationForAnotherAddress)
    );
}

fn registration(username: &'static str, email: &'static str) -> [(&'static str, &'static str); 6] {
    [
        (attribute::USERNAME, username),
        (attribute::EMAIL, email),
        (attribute::FIRST_NAME, "Some"),
        (attribute::LAST_NAME, "One"),
        (field::PASSWORD, NEW_PASSWORD),
        (field::PASSWORD_CONFIRM, NEW_PASSWORD),
    ]
}

fn refuses_the_address(login: &Login) -> bool {
    matches!(page_of(login), Page::Register { errors, .. }
        if errors.iter().any(|error| error.field() == attribute::EMAIL))
}

#[tokio::test]
async fn registering_with_another_address_is_refused_and_creates_no_user() {
    let f = Fixture::new().await;
    let (invitation, link) = f.invite(NEWCOMER, TimeDelta::hours(12)).await;
    let opened = f.open(&Jar::default(), &link).await;
    let jar = Jar::default().absorb(&opened);
    let refused = f
        .submit(&jar, &opened, &registration("squatter", SQUATTED))
        .await;
    assert!(refuses_the_address(&refused), "got {:?}", refused.outcome);
    assert!(!f.has_user("squatter").await);
    assert!(f.invitation_exists(&invitation).await);

    let registered = f
        .submit(&jar, &refused, &registration("newcomer", NEWCOMER))
        .await;
    assert!(asks_to_join(&registered), "got {:?}", registered.outcome);
}

#[tokio::test]
async fn switching_to_registration_keeps_the_invited_address() {
    let f = Fixture::new().await;
    f.allow_registration().await;
    let (_, link) = f.invite(JANE, TimeDelta::hours(12)).await;
    let opened = f.open(&Jar::default(), &link).await;
    let jar = Jar::default().absorb(&opened);
    let registering = f.switch(&jar, &opened, LoginFlow::Registration).await;
    let refused = f
        .submit(&jar, &registering, &registration("squatter", SQUATTED))
        .await;
    assert!(refuses_the_address(&refused), "got {:?}", refused.outcome);
    assert!(!f.has_user("squatter").await);
}

#[tokio::test]
async fn an_account_holding_the_invited_address_unverified_is_not_the_invitee() {
    let f = Fixture::new().await;
    let claimant = f.user("joe").await;
    let (invitation, link) = f.invite(JOE, TimeDelta::hours(12)).await;

    let opened = f.open(&Jar::default(), &link).await;

    assert_eq!(
        opened.outcome,
        Outcome::Error(Message::AuthenticationFailed),
        "the profile requires an address, so the account keeps its claim and nobody goes on"
    );
    assert_eq!(f.user("joe").await, claimant);
    assert!(!f.is_member("joe").await);
    assert!(f.invitation_exists(&invitation).await);
}

#[tokio::test]
async fn the_invitee_registers_although_an_account_claimed_the_address_unverified() {
    let f = Fixture::new().await;
    f.make_email_optional().await;
    let claimant = f.user("joe").await;
    let (_, link) = f.invite(JOE, TimeDelta::hours(12)).await;
    let opened = f.open(&Jar::default(), &link).await;
    let jar = Jar::default().absorb(&opened);
    let registered = f.submit(&jar, &opened, &registration("joseph", JOE)).await;
    assert!(asks_to_join(&registered), "got {:?}", registered.outcome);
    let joined = f.submit(&jar, &registered, &ACCEPT).await;
    assert!(lands(&joined), "got {:?}", joined.outcome);

    assert!(f.is_member("joseph").await);
    assert!(f.user("joseph").await.email.unwrap().verified);
    let left = f.user("joe").await;
    assert_eq!((left.id, left.email), (claimant.id, None));
    assert!(!f.is_member("joe").await);
    assert!(
        f.events()
            .await
            .iter()
            .any(|event| event.kind == EventKind::UpdateEmail && event.user_id == Some(claimant.id)),
        "the lost address is recorded"
    );
}

#[tokio::test]
async fn declining_keeps_the_user_out_and_the_invitation() {
    let f = Fixture::new().await;
    let (invitation, link) = f.invite(JANE, TimeDelta::hours(12)).await;
    let opened = f.open(&Jar::default(), &link).await;
    let jar = Jar::default().absorb(&opened);
    let asked = f.submit(&jar, &opened, &credentials("jane")).await;
    let declined = f.submit(&jar, &asked, &[(field::JOIN, "decline")]).await;
    assert_eq!(declined.outcome, Outcome::Error(Message::AccessDenied));
    assert!(!f.is_member("jane").await);
    assert!(f.invitation_exists(&invitation).await);
}

#[tokio::test]
async fn revoked_expired_and_disabled_invitations_do_not_open() {
    let f = Fixture::new().await;
    let expired = f.invite(JANE, -TimeDelta::minutes(1)).await.1;
    let (revoked, revoked_link) = f.invite(NEWCOMER, TimeDelta::hours(12)).await;
    let tx = f.store.begin(f.tenant.context()).await.unwrap();
    tx.organization_invitations()
        .delete(f.realm.context(), revoked.id)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    for link in [&expired, &revoked_link] {
        let opened = f.open(&Jar::default(), link).await;
        assert_eq!(opened.outcome, Outcome::Error(Message::ExpiredLink));
    }

    let (_, pending) = f.invite("someone@example.com", TimeDelta::hours(12)).await;
    let tx = f.store.begin(f.tenant.context()).await.unwrap();
    tx.organizations()
        .update(Organization {
            enabled: false,
            ..f.acme.clone()
        })
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let opened = f.open(&Jar::default(), &pending).await;
    assert_eq!(opened.outcome, Outcome::Error(Message::ExpiredLink));
}
