use crate::common::{Fixture, optional_email};
use chrono::{TimeDelta, Utc};
use kc_authn::required_action::RESEND_COOLDOWN;
use kc_authn::{ActionsResult, Form, Message, Notification, Page};
use kc_model::vocabulary::required_action;
use kc_model::{Alias, AuthenticationSession, Email, Realm, User};
use kc_storage::Store;

const ADDRESS: &str = "jane@example.com";

fn address() -> Email {
    Email::parse(ADDRESS).unwrap()
}

fn verifying(realm: Realm) -> Realm {
    Realm {
        login: kc_model::realm::LoginSettings {
            verify_email: true,
            ..realm.login
        },
        ..realm
    }
}

async fn saved(f: &Fixture, user: User) -> User {
    let tx = f.store.begin(f.tenant.context()).await.unwrap();
    let user = tx.users().update(user).await.unwrap();
    tx.commit().await.unwrap();
    user
}

fn shown(result: ActionsResult) -> (AuthenticationSession, Page, Vec<Notification>) {
    match result {
        ActionsResult::Challenge {
            session,
            page,
            notifications,
        } => (session, page, notifications),
        other => panic!("a page was expected, got {other:?}"),
    }
}

fn verify_page(message: Option<Message>) -> Page {
    Page::VerifyEmail {
        address: address(),
        message,
    }
}

#[tokio::test]
async fn unverified_addresses_get_one_link_and_throttled_resends() {
    let f = Fixture::new(verifying).await;
    let user = f.user(false).await;
    let user = saved(&f, user.with_email(address(), false)).await;
    let sent = Notification::VerifyEmail {
        user: user.id,
        address: address(),
    };
    let now = Utc::now();

    let (session, page, notifications) =
        shown(f.actions_at(f.session(&[]), user.clone(), None, now).await);
    assert_eq!(page, verify_page(None));
    assert_eq!(notifications, std::slice::from_ref(&sent));

    let (session, page, notifications) =
        shown(f.actions_at(session, user.clone(), None, now).await);
    assert_eq!(page, verify_page(None));
    assert_eq!(notifications, [], "showing the page again sends nothing");

    let resend = || Some(Form::default());
    let (session, page, notifications) =
        shown(f.actions_at(session, user.clone(), resend(), now).await);
    assert_eq!(page, verify_page(Some(Message::ResendTooSoon)));
    assert_eq!(notifications, []);

    let later = now + TimeDelta::from_std(RESEND_COOLDOWN).unwrap();
    let (session, page, notifications) =
        shown(f.actions_at(session, user.clone(), resend(), later).await);
    assert_eq!(page, verify_page(Some(Message::EmailSent)));
    assert_eq!(notifications, [sent]);

    let verified = saved(&f, user.with_email(address(), true)).await;
    assert!(matches!(
        f.actions_at(session, verified, resend(), later).await,
        ActionsResult::Done { .. }
    ));
}

#[tokio::test]
async fn realms_that_do_not_verify_ask_only_users_with_the_action() {
    let f = Fixture::new(|realm| realm).await;
    let user = f.user(false).await;
    let user = saved(&f, user.with_email(address(), false)).await;
    assert!(matches!(
        f.actions(f.session(&[]), user.clone(), None).await,
        ActionsResult::Done { .. }
    ));
    let asked = saved(
        &f,
        user.with_required_action(Alias::parse(required_action::VERIFY_EMAIL).unwrap()),
    )
    .await;
    let (_, page, _) = shown(f.actions(f.session(&[]), asked, None).await);
    assert_eq!(page, verify_page(None));
}

#[tokio::test]
async fn users_without_an_address_keep_the_action_for_later() {
    let f = Fixture::new(|realm| optional_email(verifying(realm))).await;
    let user = f.user(false).await;
    let action = Alias::parse(required_action::VERIFY_EMAIL).unwrap();
    let user = saved(
        &f,
        User {
            email: None,
            ..user.with_required_action(action.clone())
        },
    )
    .await;
    let ActionsResult::Done { user, .. } = f.actions(f.session(&[]), user, None).await else {
        panic!("nothing can be verified without an address");
    };
    assert!(user.required_actions.contains(&action));
}
