use crate::common::complete_profile;
use std::collections::BTreeSet;
use std::sync::Arc;

use kc_authn::vocabulary::field;
use kc_authn::{Form, Message, Page};
use kc_core::{default_keys, provision_tenant};
use kc_crypto::{HashVerifiers, KeyRing, PasswordHashing, s256_challenge};
use kc_login::action::execute_actions_link;
use kc_login::vocabulary::link;
use kc_login::{Browser, Login, LoginFlow, LoginService, MailKind, Navigation, Outcome};
use kc_model::vocabulary::{attribute, required_action};
use kc_model::{
    Alias, Client, ClientId, Credential, CredentialData, CredentialId, Email, GrantType,
    OidcSettings, Quotas, Realm, RealmId, Secret, Tenant, TenantId, Timestamp, User, UserId,
};
use kc_oidc::authorize::AuthorizationResponse;
use kc_oidc::vocabulary::{param, pkce, response_type};
use kc_oidc::{Issuer, KeySource, Params, StoredKeys};
use kc_storage::Store;
use kc_storage_memory::MemoryStore;
use url::Url;

const ISSUER: &str = "https://idp.example/realms/main";
const REDIRECT_URI: &str = "https://app.example/cb";
const PASSWORD: &str = "correct horse battery staple";
const NEW_PASSWORD: &str = "Brand-New-Secret-99";
const ADDRESS: &str = "jane@example.com";

struct Fixture {
    store: MemoryStore,
    tenant: Tenant,
    realm: Realm,
    user: User,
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
    async fn new(change: impl FnOnce(Realm) -> Realm) -> Self {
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
        let realm = tx.realms().update(change(realm)).await.unwrap();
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
        let user = tx
            .users()
            .create(complete_profile(
                User::new(
                    UserId::generate(),
                    realm.context(),
                    "jane".parse().unwrap(),
                    now,
                )
                .with_email(Email::parse(ADDRESS).unwrap(), false),
            ))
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

    async fn open(&self, jar: &Jar, link: &Url, confirmed: bool) -> Login {
        let key = key_of(link);
        Box::pin(self.with_browser(jar, async |browser| {
            self.service
                .open_link(browser, &key, confirmed)
                .await
                .unwrap()
        }))
        .await
    }

    async fn stored_user(&self) -> User {
        let tx = self.store.begin(self.tenant.context()).await.unwrap();
        let user = tx
            .users()
            .get(self.realm.context(), self.user.id)
            .await
            .unwrap()
            .unwrap();
        tx.rollback().await.unwrap();
        user
    }

    async fn password_is(&self, password: &str) -> bool {
        let tx = self.store.begin(self.tenant.context()).await.unwrap();
        let credentials = tx
            .credentials()
            .list_for_user(self.realm.context(), self.user.id)
            .await
            .unwrap();
        tx.rollback().await.unwrap();
        credentials.iter().any(|credential| match &credential.data {
            CredentialData::Password(hash) => HashVerifiers::built_in().verify(hash, password),
            _ => false,
        })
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

fn key_of(link: &Url) -> String {
    link.query_pairs()
        .find(|(name, _)| name == link::KEY)
        .map(|(_, value)| value.into_owned())
        .expect("the link carries its token")
}

fn issued_code(login: &Login) -> bool {
    matches!(
        &login.outcome,
        Outcome::Respond(AuthorizationResponse::Redirect(url))
            if url.query_pairs().any(|(name, _)| name == param::CODE)
    )
}

fn verifying(realm: Realm) -> Realm {
    Realm {
        login: kc_model::realm::LoginSettings {
            verify_email: true,
            reset_password: true,
            user_registration: true,
            ..realm.login
        },
        ..realm
    }
}

async fn sign_in(f: &Fixture) -> (Jar, Login) {
    let started = f.authorize(&Jar::default()).await;
    let jar = Jar::default().absorb(&started);
    let login = f
        .submit(
            &jar,
            &started,
            &[(field::USERNAME, "jane"), (field::PASSWORD, PASSWORD)],
        )
        .await;
    (jar.absorb(&login), login)
}

#[tokio::test]
async fn verification_links_continue_the_login_in_the_same_browser() {
    let f = Fixture::new(verifying).await;
    let (jar, asked) = sign_in(&f).await;
    assert_eq!(
        page_of(&asked),
        &Page::VerifyEmail {
            address: Email::parse(ADDRESS).unwrap(),
            message: None
        }
    );
    let [mail] = asked.mails.as_slice() else {
        panic!("one e-mail expected, got {:?}", asked.mails)
    };
    assert_eq!(mail.kind, MailKind::VerifyEmail);
    assert_eq!(mail.to.as_str(), ADDRESS);
    assert!(mail.link.as_str().starts_with(ISSUER));

    let done = f.open(&jar, &mail.link, false).await;
    assert!(issued_code(&done), "got {:?}", done.outcome);
    assert!(f.stored_user().await.email.unwrap().verified);

    let again = f.open(&jar, &mail.link, false).await;
    assert_eq!(again.outcome, Outcome::Error(Message::ExpiredLink));
}

#[tokio::test]
async fn links_opened_elsewhere_ask_first_and_leave_the_login_where_it_was() {
    let f = Fixture::new(verifying).await;
    let (jar, asked) = sign_in(&f).await;
    let link = asked.mails[0].link.clone();
    let phone = Jar::default();

    let confirm = f.open(&phone, &link, false).await;
    assert_eq!(
        confirm.outcome,
        Outcome::Confirm {
            key: key_of(&link),
            username: f.user.username.clone(),
            address: f.user.email_address().cloned(),
        }
    );
    assert!(!f.stored_user().await.email.unwrap().verified, "not yet");
    let verified = f.open(&phone, &link, true).await;
    assert_eq!(
        verified.outcome,
        Outcome::Info {
            message: Message::EmailVerified,
            link: None
        }
    );

    let resumed = f.submit(&jar, &asked, &[]).await;
    assert!(issued_code(&resumed), "got {:?}", resumed.outcome);
}

#[tokio::test]
async fn tampered_links_are_refused() {
    let f = Fixture::new(verifying).await;
    let (_, asked) = sign_in(&f).await;
    let link = &asked.mails[0].link;
    let tampered = Url::parse_with_params(
        link.as_str().split('?').next().unwrap(),
        [(link::KEY, format!("{}x", key_of(link)))],
    )
    .unwrap();
    let refused = f.open(&Jar::default(), &tampered, true).await;
    assert_eq!(refused.outcome, Outcome::Error(Message::ExpiredLink));
}

#[tokio::test]
async fn reset_links_move_the_login_to_the_browser_that_opens_them() {
    let f = Fixture::new(verifying).await;
    let started = f.authorize(&Jar::default()).await;
    let jar = Jar::default().absorb(&started);
    let choose = f.switch(&jar, &started, LoginFlow::ResetCredentials).await;
    assert!(matches!(page_of(&choose), Page::ResetCredentials { .. }));
    let sent = f.submit(&jar, &choose, &[(field::USERNAME, ADDRESS)]).await;
    assert_eq!(page_of(&sent), &Page::EmailSent);
    let [mail] = sent.mails.as_slice() else {
        panic!("one e-mail expected, got {:?}", sent.mails)
    };
    assert_eq!(mail.kind, MailKind::ResetCredentials);

    let phone = Jar::default();
    let confirm = f.open(&phone, &mail.link, false).await;
    assert!(matches!(confirm.outcome, Outcome::Confirm { .. }));
    let opened = f.open(&phone, &mail.link, true).await;
    assert!(matches!(page_of(&opened), Page::UpdatePassword { .. }));
    let phone = phone.absorb(&opened);
    assert!(phone.binding.is_some(), "the phone gets the login");
    let done = f
        .submit(
            &phone,
            &opened,
            &[
                (field::PASSWORD_NEW, NEW_PASSWORD),
                (field::PASSWORD_CONFIRM, NEW_PASSWORD),
            ],
        )
        .await;
    assert!(issued_code(&done), "got {:?}", done.outcome);
    assert!(f.password_is(NEW_PASSWORD).await);
    assert!(f.stored_user().await.email.unwrap().verified);

    let stale = f.submit(&jar, &sent, &[]).await;
    assert_eq!(stale.outcome, Outcome::Error(Message::SessionExpired));
}

#[tokio::test]
async fn flows_the_realm_does_not_offer_cannot_be_switched_to() {
    let f = Fixture::new(|realm| realm).await;
    let started = f.authorize(&Jar::default()).await;
    let jar = Jar::default().absorb(&started);
    for flow in [LoginFlow::Registration, LoginFlow::ResetCredentials] {
        let refused = f.switch(&jar, &started, flow).await;
        assert_eq!(refused.outcome, Outcome::Error(Message::InvalidRequest));
    }
    let back = f.switch(&jar, &started, LoginFlow::Browser).await;
    assert!(matches!(page_of(&back), Page::Login { .. }));
}

#[tokio::test]
async fn registered_users_verify_their_address_and_get_a_code() {
    let f = Fixture::new(verifying).await;
    let started = f.authorize(&Jar::default()).await;
    let jar = Jar::default().absorb(&started);
    let form = f.switch(&jar, &started, LoginFlow::Registration).await;
    assert!(matches!(page_of(&form), Page::Register { .. }));
    let registered = f
        .submit(
            &jar,
            &form,
            &[
                (attribute::USERNAME, "john"),
                (attribute::EMAIL, "john@example.com"),
                (attribute::FIRST_NAME, "John"),
                (attribute::LAST_NAME, "Doe"),
                (field::PASSWORD, NEW_PASSWORD),
                (field::PASSWORD_CONFIRM, NEW_PASSWORD),
            ],
        )
        .await;
    assert!(matches!(page_of(&registered), Page::VerifyEmail { .. }));
    let [mail] = registered.mails.as_slice() else {
        panic!("one e-mail expected, got {:?}", registered.mails)
    };
    assert_eq!(mail.to.as_str(), "john@example.com");
    let done = f.open(&jar, &mail.link, false).await;
    assert!(issued_code(&done), "got {:?}", done.outcome);
}

#[tokio::test]
async fn execute_actions_links_run_the_actions_and_link_back() {
    let f = Fixture::new(|realm| realm).await;
    let back = Url::parse(REDIRECT_URI).unwrap();
    let keys = f.keys().await;
    let tx = f.store.begin(f.tenant.context()).await.unwrap();
    let client = tx
        .clients()
        .get_by_client_id(f.realm.context(), &"spa".parse().unwrap())
        .await
        .unwrap()
        .unwrap();
    tx.rollback().await.unwrap();
    let issuer = Issuer {
        url: ISSUER,
        keys: &keys,
        now: Timestamp::now(),
    };
    let actions = BTreeSet::from([Alias::parse(required_action::UPDATE_PASSWORD).unwrap()]);
    let foreign = Url::parse("https://evil.example/cb").unwrap();
    assert_eq!(
        execute_actions_link(
            &issuer,
            &f.realm,
            &client,
            &f.user,
            actions.clone(),
            foreign
        )
        .unwrap(),
        None
    );
    let stale = execute_actions_link(
        &issuer,
        &f.realm,
        &client,
        &f.user,
        actions.clone(),
        back.clone(),
    )
    .unwrap()
    .unwrap();
    let link = execute_actions_link(&issuer, &f.realm, &client, &f.user, actions, back.clone())
        .unwrap()
        .unwrap();

    let jar = Jar::default();
    let opened = f.open(&jar, &link, true).await;
    assert!(matches!(page_of(&opened), Page::UpdatePassword { .. }));
    let jar = jar.absorb(&opened);
    let done = f
        .submit(
            &jar,
            &opened,
            &[
                (field::PASSWORD_NEW, NEW_PASSWORD),
                (field::PASSWORD_CONFIRM, NEW_PASSWORD),
            ],
        )
        .await;
    assert_eq!(
        done.outcome,
        Outcome::Info {
            message: Message::AccountUpdated,
            link: Some(back)
        }
    );
    assert!(done.cookies.identity.is_none(), "nobody is signed in");
    assert!(f.password_is(NEW_PASSWORD).await);

    let tx = f.store.begin(f.tenant.context()).await.unwrap();
    let user = tx
        .users()
        .get(f.realm.context(), f.user.id)
        .await
        .unwrap()
        .unwrap();
    tx.users()
        .update(user.with_email(NEW_ADDRESS.parse().unwrap(), true))
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let late = f.open(&Jar::default(), &stale, true).await;
    assert!(
        matches!(
            late.outcome,
            Outcome::Info {
                message: Message::ExpiredLink,
                ..
            }
        ),
        "the link was sent to another address, got {:?}",
        late.outcome
    );
}

const NEW_ADDRESS: &str = "jane@new.example";

/// The fixture's user, verified, with `update-email` enabled and pending.
async fn changing_address(f: &Fixture) {
    let tx = f.store.begin(f.tenant.context()).await.unwrap();
    let realm = f.realm.context();
    let alias: Alias = required_action::UPDATE_EMAIL.parse().unwrap();
    let action = tx
        .required_actions()
        .get_by_alias(realm, &alias)
        .await
        .unwrap()
        .unwrap();
    tx.required_actions()
        .update(kc_model::RequiredAction {
            enabled: true,
            ..action
        })
        .await
        .unwrap();
    tx.users()
        .update(
            f.user
                .clone()
                .with_email(Email::parse(ADDRESS).unwrap(), true)
                .with_required_action(alias),
        )
        .await
        .unwrap();
    tx.commit().await.unwrap();
}

#[tokio::test]
async fn new_addresses_change_once_their_link_is_opened() {
    let f = Fixture::new(verifying).await;
    changing_address(&f).await;
    let (jar, asked) = sign_in(&f).await;
    assert!(
        matches!(page_of(&asked), Page::UpdateEmail { pending: None, .. }),
        "{:?}",
        asked.outcome
    );
    let sent = f
        .submit(&jar, &asked, &[(attribute::EMAIL, NEW_ADDRESS)])
        .await;
    let [mail] = sent.mails.as_slice() else {
        panic!("one e-mail expected, got {:?}", sent.mails)
    };
    assert_eq!(mail.kind, MailKind::UpdateEmail);
    assert_eq!(mail.to.as_str(), NEW_ADDRESS);
    assert_eq!(
        f.stored_user().await.email_address().map(Email::as_str),
        Some(ADDRESS),
        "not before the link is opened"
    );

    let done = f.open(&jar, &mail.link, false).await;
    assert!(issued_code(&done), "got {:?}", done.outcome);
    let user = f.stored_user().await;
    let email = user.email.as_ref().unwrap();
    assert_eq!(email.address.as_str(), NEW_ADDRESS);
    assert!(email.verified);
    assert!(
        !user
            .required_actions
            .contains(required_action::UPDATE_EMAIL)
    );

    let again = f.open(&jar, &mail.link, false).await;
    assert_eq!(again.outcome, Outcome::Error(Message::ExpiredLink));
}

#[tokio::test]
async fn links_for_an_address_that_changed_meanwhile_no_longer_work() {
    let f = Fixture::new(verifying).await;
    changing_address(&f).await;
    let (jar, asked) = sign_in(&f).await;
    let sent = f
        .submit(&jar, &asked, &[(attribute::EMAIL, NEW_ADDRESS)])
        .await;
    let link = sent.mails[0].link.clone();
    let tx = f.store.begin(f.tenant.context()).await.unwrap();
    let user = f.stored_user().await;
    tx.users()
        .update(user.with_email(Email::parse(OTHER_ADDRESS).unwrap(), true))
        .await
        .unwrap();
    tx.commit().await.unwrap();

    let phone = Jar::default();
    let stale = f.open(&phone, &link, true).await;
    assert_eq!(
        stale.outcome,
        Outcome::Info {
            message: Message::ExpiredLink,
            link: None
        }
    );
    assert_eq!(
        f.stored_user().await.email_address().map(Email::as_str),
        Some(OTHER_ADDRESS)
    );
}

const OTHER_ADDRESS: &str = "jane@other.example";
