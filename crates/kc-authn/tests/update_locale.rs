mod common;

use common::Fixture;
use kc_authn::ActionsResult;
use kc_authn::vocabulary::note;
use kc_model::vocabulary::attribute;
use kc_model::{AuthenticationSession, User};

const POLISH: &str = "pl";

fn picking(f: &Fixture, locale: &str) -> AuthenticationSession {
    let session = f.session(&[]);
    AuthenticationSession {
        notes: session
            .notes
            .clone()
            .into_iter()
            .chain([(note::LOCALE.to_owned(), locale.to_owned())])
            .collect(),
        ..session
    }
}

fn done(result: ActionsResult) -> User {
    match result {
        ActionsResult::Done { user, .. } => user,
        other => panic!("the actions were expected to be done, got {other:?}"),
    }
}

#[tokio::test]
async fn the_locale_picked_during_the_login_is_kept_in_the_profile() {
    let f = Fixture::new(|realm| realm).await;
    let user = f.user(false).await;

    let unpicked = done(f.actions(f.session(&[]), user.clone(), None).await);
    assert_eq!(unpicked.attribute(attribute::LOCALE), None);

    let picked = done(f.actions(picking(&f, POLISH), user, None).await);
    assert_eq!(picked.attribute(attribute::LOCALE), Some(POLISH));
    let again = done(f.actions(picking(&f, POLISH), picked.clone(), None).await);
    assert_eq!(again, picked, "an unchanged locale is not written again");
}
