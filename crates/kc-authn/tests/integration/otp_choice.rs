use crate::common::{Fixture, OTP_PERIOD, PASSWORD, credentials};
use kc_authn::vocabulary::field;
use kc_authn::{CredentialChoice, FlowResult, Form, Page, Run};
use kc_crypto::otp::{hotp, totp_step};
use kc_crypto::{base32, from_base32};
use kc_model::realm::{OtpAlgorithm, OtpDigits};
use kc_model::{
    Credential, CredentialData, CredentialId, OtpCredential, OtpMode, Secret, TimeDelta, Timestamp,
    User,
};
use kc_storage::Store;

/// The second OTP credential's secret; the fixture's first uses `crate::common::OTP_SECRET`.
const PHONE_SECRET: &[u8] = b"a second authenticator secret";
const PHONE_LABEL: &str = "Phone";

/// The fixture's user with their OTP credential and a second one, labelled.
async fn two_authenticators(f: &Fixture) -> (User, CredentialId) {
    let user = f.user(true).await;
    let tx = f.store.begin(f.tenant.context()).await.unwrap();
    let phone = tx
        .credentials()
        .create(Credential {
            label: Some(PHONE_LABEL.to_owned()),
            ..Credential::new(
                CredentialId::generate(),
                f.realm.context(),
                user.id,
                CredentialData::Otp(OtpCredential {
                    secret: Secret::new(base32(PHONE_SECRET)),
                    algorithm: OtpAlgorithm::Sha1,
                    digits: OtpDigits::Six,
                    mode: OtpMode::Totp {
                        period: OTP_PERIOD,
                        last_used_step: None,
                    },
                }),
                Timestamp::now() + TimeDelta::seconds(1),
            )
        })
        .await
        .unwrap();
    tx.commit().await.unwrap();
    (user, phone.id)
}

fn phone_code() -> String {
    let secret = from_base32(&base32(PHONE_SECRET)).unwrap();
    hotp(
        &secret,
        totp_step(Timestamp::now(), OTP_PERIOD),
        OtpDigits::Six,
        OtpAlgorithm::Sha1,
    )
    .unwrap()
}

fn answer(code: &str, selected: Option<CredentialId>) -> Form {
    Form::new(
        [(field::OTP.to_owned(), code.to_owned())]
            .into_iter()
            .chain(selected.map(|id| (field::SELECTED_CREDENTIAL.to_owned(), id.to_string()))),
    )
}

async fn at_otp_page(f: &Fixture) -> Run {
    let login = f.run(f.session(&[]), None, None).await;
    f.run(login.session, Some(credentials(PASSWORD)), None)
        .await
}

fn rejected(run: &Run) -> bool {
    matches!(
        &run.result,
        FlowResult::Challenge(Page::Otp {
            message: Some(_),
            ..
        })
    )
}

#[tokio::test]
async fn users_with_several_authenticators_choose_one() {
    let f = Fixture::new(|realm| realm).await;
    let (user, phone) = two_authenticators(&f).await;
    let asked = at_otp_page(&f).await;
    let FlowResult::Challenge(Page::Otp {
        credentials,
        selected,
        message: None,
    }) = &asked.result
    else {
        panic!("the OTP page was expected, got {:?}", asked.result)
    };
    assert_eq!(credentials.len(), 2);
    assert_eq!(
        credentials.last(),
        Some(&CredentialChoice {
            id: phone,
            label: Some(PHONE_LABEL.to_owned()),
        })
    );
    assert_eq!(*selected, credentials.first().map(|choice| choice.id));

    let unchosen = f
        .run(
            asked.session.clone(),
            Some(answer(&phone_code(), None)),
            None,
        )
        .await;
    assert!(
        rejected(&unchosen),
        "without a choice, only the first authenticator's codes count"
    );
    let chosen = f
        .run(
            unchosen.session,
            Some(answer(&phone_code(), Some(phone))),
            None,
        )
        .await;
    assert_eq!(chosen.result, FlowResult::Authenticated(user));
}

#[tokio::test]
async fn credentials_of_others_cannot_be_chosen() {
    let f = Fixture::new(|realm| realm).await;
    two_authenticators(&f).await;
    let asked = at_otp_page(&f).await;
    let foreign = f
        .run(
            asked.session,
            Some(answer(&phone_code(), Some(CredentialId::generate()))),
            None,
        )
        .await;
    assert!(rejected(&foreign));
}

#[tokio::test]
async fn a_single_authenticator_offers_no_choice() {
    let f = Fixture::new(|realm| realm).await;
    f.user(true).await;
    let asked = at_otp_page(&f).await;
    assert!(
        matches!(
            &asked.result,
            FlowResult::Challenge(Page::Otp {
                credentials,
                selected: Some(_),
                ..
            }) if credentials.is_empty()
        ),
        "{:?}",
        asked.result
    );
}
