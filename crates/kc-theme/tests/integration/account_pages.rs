use kc_authn::vocabulary::field;
use kc_authn::{CurrentPassword, FieldInput, FormError, FormField, Message, Page};
use kc_core::{FieldError, FieldErrorKind, PolicyViolation};
use kc_model::vocabulary::attribute;
use kc_model::{CredentialKind, Email, Locale, Realm, RealmId, StringMap, TenantContext, TenantId};
use kc_theme::{Audience, Links, PageRenderer, ProviderLink, Theme, View};
use url::Url;

const ACTION: &str = "/realms/main/login-actions/authenticate?session=1";
const REGISTRATION: &str = "/realms/main/login-actions/registration?session=1";
const RESET: &str = "/realms/main/login-actions/reset-credentials?session=1";
const LOGIN: &str = "/realms/main/login-actions/authenticate?session=2";
const CORP: &str = "Corp";
const CORP_LOGIN: &str = "/realms/main/broker/corp/login?session=1";
const NONCE: &str = "n0nce";

const TOKEN: &str = "t0ken";

fn render(view: View<'_>, locale: &str) -> String {
    let realm = Realm::new(
        RealmId::generate(),
        TenantContext::new(TenantId::generate()),
        "main".parse().unwrap(),
    );
    let locale = Locale::parse(locale).unwrap();
    Theme::built_in()
        .unwrap()
        .render(
            view,
            Audience::of_realm(
                &realm,
                &locale,
                &StringMap::new(),
                "/t/acme/realms/main/resources",
            ),
            NONCE,
        )
        .map(|html| html.replace("&#x2f;", "/"))
        .unwrap()
}

fn flow(page: &Page, links: Links<'_>, locale: &str) -> String {
    render(
        View::Flow {
            page,
            action: ACTION,
            token: TOKEN,
            links,
        },
        locale,
    )
}

fn field(name: &str, value: Option<&str>) -> FormField {
    FormField {
        name: name.to_owned(),
        label: None,
        required: true,
        value: value.map(str::to_owned),
        input: FieldInput::default(),
        group: None,
    }
}

#[test]
fn login_pages_link_to_the_flows_the_realm_offers() {
    let page = Page::Login {
        username: None,
        message: None,
        passkey: None,
    };
    let offered = flow(
        &page,
        Links {
            login: None,
            registration: Some(REGISTRATION),
            reset_credentials: Some(RESET),
            identity_providers: &[ProviderLink {
                name: CORP,
                url: CORP_LOGIN,
            }],
            cancellable: false,
            restart: false,
            another_way: false,
            locales: &[],
        },
        "en",
    );
    assert!(offered.contains(&format!(r#"href="{REGISTRATION}""#)));
    assert!(offered.contains(&format!(r#"href="{RESET}""#)));
    assert!(offered.contains("Forgot password?"));
    assert!(offered.contains(&format!(r#"<a href="{CORP_LOGIN}">{CORP}</a>"#)));
    assert!(offered.contains("Or sign in with"));
    let plain = flow(&page, Links::default(), "en");
    assert!(!plain.contains("Forgot password?"));
    assert!(!plain.contains("New user?"));
    assert!(!plain.contains("Or sign in with"));
}

#[test]
fn registration_shows_errors_next_to_their_fields() {
    let page = Page::Register {
        attributes: vec![
            field(attribute::USERNAME, Some("<b>jane</b>")),
            field(attribute::EMAIL, Some("jane@example.com")),
            field(attribute::FIRST_NAME, None),
        ],
        terms: true,
        human_check: None,
        errors: vec![
            FormError::Attribute(FieldError::new(
                attribute::USERNAME,
                FieldErrorKind::AlreadyInUse,
            )),
            FormError::Attribute(FieldError::new(
                attribute::FIRST_NAME,
                FieldErrorKind::Required,
            )),
            FormError::Policy {
                field: field::PASSWORD,
                violation: PolicyViolation::TooShort { min: 12 },
            },
        ],
    };
    let html = flow(
        &page,
        Links {
            login: Some(LOGIN),
            ..Links::default()
        },
        "pl",
    );
    assert!(html.contains("Utwórz konto"));
    assert!(html.contains("Ta nazwa użytkownika jest już zajęta."));
    assert!(html.contains("Uzupełnij pole Imię."));
    assert!(html.contains("Użyj co najmniej 12 znaków."));
    assert!(html.contains(r#"autocomplete="given-name""#));
    assert!(html.contains("&lt;b&gt;jane&lt;/b&gt;"));
    assert!(!html.contains("<b>jane</b>"));
    assert!(html.contains(&format!(r#"href="{LOGIN}""#)));
    assert!(html.contains(TERMS_CHECKBOX), "the form asks for the terms");
    assert!(html.contains(ACCEPT_TERMS_PL));
}

const TERMS_CHECKBOX: &str = r#"<input type="checkbox" name="terms_accepted" required>"#;
const ACCEPT_TERMS_PL: &str = "Akceptuję regulamin";

#[test]
fn verification_names_the_address_and_offers_a_resend() {
    let page = Page::VerifyEmail {
        address: Email::parse("jane@example.com").unwrap(),
        message: Some(Message::ResendTooSoon),
    };
    let html = flow(&page, Links::default(), "en");
    assert!(html.contains("We sent an email with a link to jane@example.com."));
    assert!(html.contains("Please wait a moment"));
    assert!(html.contains(&format!(r#"action="{ACTION}""#)));
}

#[test]
fn reset_pages_never_say_whether_the_account_exists() {
    let choose = Page::ResetCredentials {
        username: None,
        message: None,
    };
    assert!(flow(&choose, Links::default(), "en").contains("Forgot your password?"));
    let sent = flow(&Page::EmailSent, Links::default(), "pl");
    assert!(sent.contains("Wkrótce otrzymasz e-mail z dalszymi instrukcjami."));
}

#[test]
fn info_and_confirmation_pages() {
    let back = Url::parse("https://app.example/cb").unwrap();
    let info = render(
        View::Info {
            message: Message::AccountUpdated,
            link: Some(&back),
        },
        "en",
    );
    assert!(info.contains("Your account has been updated."));
    assert!(info.contains(r#"href="https://app.example/cb""#));
    let confirm = render(
        View::ConfirmLink {
            action: "/realms/main/login-actions/action-token",
            key: "a.b.c",
            username: "jane",
            address: Some("jane@example.com"),
        },
        "en",
    );
    assert!(confirm.contains(r#"name="key" value="a.b.c""#));
    assert!(confirm.contains("Continue in this browser?"));
    assert!(
        confirm
            .contains("The link is for the account jane and the e-mail address jane@example.com."),
        "{confirm}"
    );
    let nameless = render(
        View::ConfirmLink {
            action: "/realms/main/login-actions/action-token",
            key: "a.b.c",
            username: "jane",
            address: None,
        },
        "en",
    );
    assert!(
        nameless.contains("The link is for the account jane."),
        "{nameless}"
    );
}

const CANCEL_BUTTON: &str = r#"name="cancel-aia""#;

#[test]
fn actions_clients_asked_for_can_be_cancelled() {
    let page = Page::UpdatePassword {
        current: CurrentPassword::NotAsked,
        message: None,
        violations: Vec::new(),
    };
    let asked = flow(
        &page,
        Links {
            login: Some(LOGIN),
            cancellable: true,
            ..Links::default()
        },
        "en",
    );
    assert!(asked.contains(CANCEL_BUTTON), "{asked}");
    let required = flow(
        &page,
        Links {
            login: Some(LOGIN),
            ..Links::default()
        },
        "en",
    );
    assert!(!required.contains(CANCEL_BUTTON));
}

const CURRENT_PASSWORD_FIELD: &str = r#"autocomplete="current-password""#;

#[test]
fn password_changes_ask_for_the_current_password_when_the_page_says_so() {
    let page = |current| Page::UpdatePassword {
        current,
        message: Some(Message::InvalidCurrentPassword),
        violations: Vec::new(),
    };
    let links = || Links {
        login: Some(LOGIN),
        ..Links::default()
    };
    let asked = flow(&page(CurrentPassword::Asked), links(), "en");
    assert!(asked.contains(CURRENT_PASSWORD_FIELD), "{asked}");
    assert!(asked.contains("Current password"));
    assert!(asked.contains("The current password is not correct."));
    let not_asked = flow(&page(CurrentPassword::NotAsked), links(), "pl");
    assert!(!not_asked.contains(CURRENT_PASSWORD_FIELD), "{not_asked}");
    assert!(not_asked.contains("Obecne hasło jest nieprawidłowe."));
}

const DELETE_BUTTON: &str = r#"name="delete" value="confirm""#;
const OTP_LABEL: &str = "Phone";

#[test]
fn deletions_name_what_they_delete_and_can_be_cancelled() {
    let cancellable = Links {
        cancellable: true,
        ..Links::default()
    };
    let named = flow(
        &Page::DeleteCredential {
            kind: CredentialKind::Otp,
            label: Some(OTP_LABEL.to_owned()),
        },
        cancellable,
        "en",
    );
    assert!(named.contains(&format!("delete “{OTP_LABEL}”")), "{named}");
    assert!(named.contains(DELETE_BUTTON));
    assert!(named.contains(CANCEL_BUTTON));
    let unnamed = flow(
        &Page::DeleteCredential {
            kind: CredentialKind::Otp,
            label: None,
        },
        cancellable,
        "pl",
    );
    assert!(
        unnamed.contains("„Aplikacja uwierzytelniająca”"),
        "{unnamed}"
    );
    let account = flow(&Page::DeleteAccount, cancellable, "en");
    assert!(account.contains("Delete account"));
    assert!(account.contains(DELETE_BUTTON));
    assert!(account.contains(CANCEL_BUTTON));
}

const LAST_NAME_VALUE: &str = "Doe";

#[test]
fn profile_updates_show_the_values_and_their_errors() {
    let page = Page::UpdateProfile {
        attributes: vec![
            field(attribute::EMAIL, Some("jane@example.com")),
            field(attribute::LAST_NAME, Some(LAST_NAME_VALUE)),
            field(attribute::FIRST_NAME, None),
        ],
        errors: vec![FormError::Attribute(FieldError::new(
            attribute::FIRST_NAME,
            FieldErrorKind::Required,
        ))],
    };
    let shown = flow(
        &page,
        Links {
            cancellable: true,
            ..Links::default()
        },
        "en",
    );
    assert!(shown.contains("Update your profile"), "{shown}");
    assert!(shown.contains(&format!(r#"value="{LAST_NAME_VALUE}""#)));
    assert!(shown.contains(CANCEL_BUTTON));
    let required = flow(&page, Links::default(), "pl");
    assert!(required.contains("Zaktualizuj profil"));
    assert!(!required.contains(CANCEL_BUTTON));
}

const NEW_ADDRESS: &str = "jane@new.example";
const EMAIL_INPUT: &str = r#"type="email" value="jane@new.example""#;
const PENDING_TEXT: &str = "We sent a link to jane@new.example.";

#[test]
fn update_email_pages_ask_for_the_address_and_say_where_the_link_went() {
    let asking = Page::UpdateEmail {
        attributes: vec![field(attribute::EMAIL, Some(NEW_ADDRESS))],
        pending: None,
        message: None,
        errors: Vec::new(),
    };
    let html = flow(&asking, Links::default(), "en");
    assert!(html.contains(EMAIL_INPUT), "{html}");
    assert!(!html.contains(PENDING_TEXT));

    let waiting = Page::UpdateEmail {
        attributes: vec![field(attribute::EMAIL, Some(NEW_ADDRESS))],
        pending: Some(Email::parse(NEW_ADDRESS).unwrap()),
        message: Some(Message::EmailSent),
        errors: Vec::new(),
    };
    assert!(flow(&waiting, Links::default(), "en").contains(PENDING_TEXT));
}

const CERTIFICATE_SUBJECT: &str = "CN=jane";
const CERTIFICATE_USER: &str = "jane";
const CERTIFICATE_PROMPT: &str = "Zalogować się jako jane certyfikatem CN=jane?";

#[test]
fn certificate_logins_ask_for_confirmation() {
    let page = Page::ConfirmCertificate {
        subject: CERTIFICATE_SUBJECT.to_owned(),
        username: CERTIFICATE_USER.to_owned(),
    };
    let html = flow(&page, Links::default(), "pl");
    assert!(html.contains(CERTIFICATE_PROMPT), "{html}");
    assert!(html.contains(&format!(
        r#"name="{}" value="{}""#,
        field::CERTIFICATE,
        field::CERTIFICATE_CONTINUE
    )));
}
