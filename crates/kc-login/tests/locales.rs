mod common;

use common::{Fixture, Jar, PASSWORD};
use kc_authn::Page;
use kc_login::{Login, Outcome};
use kc_model::Locale;
use kc_model::vocabulary::{attribute, required_action};
use kc_oidc::vocabulary::param;
use kc_storage::Store;

const CLIENT: &str = "spa";
const POLISH: &str = "pl";
const GERMAN: &str = "de";
const ASKED_LOCALES: &str = "de pl";

fn locales(tags: &[&str]) -> Vec<Locale> {
    tags.iter().map(|tag| Locale::parse(tag).unwrap()).collect()
}

fn shows_page(login: &Login) -> bool {
    matches!(login.outcome, Outcome::Page { .. })
}

#[tokio::test]
async fn pages_prefer_the_picked_locale_then_the_clients() {
    let f = Fixture::new().await;
    let asked = f
        .authorize(
            &Jar::default(),
            CLIENT,
            &[(param::UI_LOCALES, ASKED_LOCALES)],
        )
        .await;
    assert!(shows_page(&asked));
    assert_eq!(asked.locales, locales(&[GERMAN, POLISH]));

    let picked = f
        .authorize(
            &Jar::default().picking(POLISH),
            CLIENT,
            &[(param::UI_LOCALES, GERMAN)],
        )
        .await;
    assert_eq!(picked.locales, locales(&[POLISH, GERMAN]));
}

#[tokio::test]
async fn the_picked_locale_becomes_the_users() {
    let f = Fixture::new().await;
    let browser = Jar::default().picking(POLISH);
    let started = f.authorize(&browser, CLIENT, &[]).await;
    let jar = browser.absorb(&started);
    let done = f.answer(&jar, &started, PASSWORD).await;
    assert!(!shows_page(&done), "{:?}", done.outcome);
    let tx = f.store.begin(f.tenant.context()).await.unwrap();
    let user = tx
        .users()
        .get(f.realm.context(), f.user.id)
        .await
        .unwrap()
        .unwrap();
    tx.rollback().await.unwrap();
    assert_eq!(user.attribute(attribute::LOCALE), Some(POLISH));

    let jar = jar.absorb(&done);
    let profile = f
        .authorize(
            &jar,
            CLIENT,
            &[(param::ACTION, required_action::UPDATE_PROFILE)],
        )
        .await;
    assert!(
        matches!(
            profile.outcome,
            Outcome::Page {
                page: Page::UpdateProfile { .. },
                ..
            }
        ),
        "{:?}",
        profile.outcome
    );
    assert_eq!(
        profile.locales,
        locales(&[POLISH]),
        "pages of a known user prefer their locale"
    );
}
