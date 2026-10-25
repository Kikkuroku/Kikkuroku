use std::time::Duration;

use kc_email::{Audience, Content, EmailRenderer, EmailTemplates, EventNotice, Notice};
use kc_model::duration::{days, hours, minutes, seconds};
use kc_model::{Locale, Realm, RealmId, StringMap, TenantContext, TenantId};
use url::Url;

const LINK: &str =
    "https://id.example/realms/main/login-actions/action-token?key=abc&client_id=app";
/// The link as an HTML attribute value; minijinja also escapes slashes.
const ESCAPED_LINK: &str = "https:&#x2f;&#x2f;id.example&#x2f;realms&#x2f;main&#x2f;login-actions&#x2f;action-token?key=abc&amp;client_id=app";

fn realm() -> Realm {
    Realm::new(
        RealmId::generate(),
        TenantContext::new(TenantId::generate()),
        "main".parse().unwrap(),
    )
}

fn render_for(realm: &Realm, notice: Notice<'_>, locale: &str, texts: &StringMap) -> Content {
    let locale = Locale::parse(locale).unwrap();
    EmailTemplates::built_in()
        .unwrap()
        .render(
            notice,
            Audience {
                realm,
                locale: &locale,
                texts,
            },
        )
        .unwrap()
}

fn render(notice: Notice<'_>, locale: &str) -> Content {
    render_for(&realm(), notice, locale, &StringMap::new())
}

fn reset_expiration(lifespan: Duration, locale: &str) -> String {
    let link = Url::parse(LINK).unwrap();
    let text = render(
        Notice::PasswordReset {
            link: &link,
            lifespan,
        },
        locale,
    )
    .text;
    text.lines()
        .find(|line| line.starts_with("This link") || line.starts_with("Link"))
        .unwrap()
        .to_owned()
}

#[test]
fn verification_emails_are_localized() {
    let link = Url::parse(LINK).unwrap();
    let content = render(
        Notice::VerifyEmail {
            link: &link,
            lifespan: hours(12),
        },
        "pl",
    );

    assert_eq!(content.subject.as_str(), "Potwierdź adres e-mail");
    assert!(
        content
            .text
            .contains("Ktoś utworzył konto main z tym adresem e-mail.")
    );
    assert!(content.text.contains(LINK));
    assert!(content.text.contains("Link wygaśnie za 12 godzin."));
    assert!(content.html.contains(r#"<html lang="pl">"#));
    assert!(
        content
            .html
            .contains(&format!(r#"<a href="{ESCAPED_LINK}""#))
    );
    assert!(content.html.contains("Potwierdź adres e-mail</a>"));
}

#[test]
fn password_reset_emails_carry_the_link() {
    let link = Url::parse(LINK).unwrap();
    let content = render(
        Notice::PasswordReset {
            link: &link,
            lifespan: minutes(5),
        },
        "en",
    );

    assert_eq!(content.subject.as_str(), "Reset your password");
    assert!(content.text.contains(LINK));
    assert!(
        content
            .text
            .contains("This link will expire within 5 minutes.")
    );
    assert!(
        content
            .html
            .contains(&format!(r#"<a href="{ESCAPED_LINK}""#))
    );
    assert!(content.html.contains("<title>Reset your password</title>"));
}

#[test]
fn organization_invitations_name_the_organization() {
    let link = Url::parse(LINK).unwrap();
    let invitation = |locale| {
        render(
            Notice::OrganizationInvitation {
                organization: "Acme <Rockets>",
                link: &link,
                lifespan: hours(12),
            },
            locale,
        )
    };

    let english = invitation("en");
    assert_eq!(
        english.subject.as_str(),
        "Invitation to join Acme <Rockets>"
    );
    assert!(
        english
            .text
            .contains("You were invited to join Acme <Rockets> on main.")
    );
    assert!(english.text.contains(LINK));
    assert!(english.html.contains("Join Acme &lt;Rockets&gt;</a>"));
    let polish = invitation("pl");
    assert_eq!(polish.subject.as_str(), "Zaproszenie do Acme <Rockets>");
    assert!(polish.text.contains("Link wygaśnie za 12 godzin."));
}

const PROVIDER: &str = "Corp <SSO>";
const LINK_ACCOUNT_SUBJECT: &str = "Link your Corp <SSO> account";
const LINK_ACCOUNT_BODY: &str =
    "Someone wants to link your main account with your Corp <SSO> account.";
const POLISH_LINK_ACCOUNT_SUBJECT: &str = "Połącz konto Corp <SSO>";
const ESCAPED_LINK_ACCOUNT_BODY: &str = "your Corp &lt;SSO&gt; account";
const ENGLISH: &str = "en";
const POLISH: &str = "pl";

#[test]
fn account_link_emails_name_the_provider() {
    let link = Url::parse(LINK).unwrap();
    let render_in = |locale| {
        render(
            Notice::LinkAccount {
                provider: PROVIDER,
                link: &link,
                lifespan: minutes(5),
            },
            locale,
        )
    };

    let english = render_in(ENGLISH);
    assert_eq!(english.subject.as_str(), LINK_ACCOUNT_SUBJECT);
    assert!(english.text.contains(LINK_ACCOUNT_BODY));
    assert!(english.text.contains(LINK));
    assert!(english.html.contains(ESCAPED_LINK_ACCOUNT_BODY));
    assert!(
        english
            .html
            .contains(&format!(r#"<a href="{ESCAPED_LINK}""#))
    );
    assert_eq!(
        render_in(POLISH).subject.as_str(),
        POLISH_LINK_ACCOUNT_SUBJECT
    );
}

#[test]
fn realm_names_are_escaped_in_html_only() {
    let realm = Realm {
        display_name: Some("<b>ACME</b> & Co".to_owned()),
        ..realm()
    };
    let content = render_for(&realm, Notice::TestConnection, "en", &StringMap::new());

    assert_eq!(
        content.subject.as_str(),
        "[<b>ACME</b> & Co] SMTP test message"
    );
    assert!(
        content
            .text
            .contains("This is a test message from <b>ACME</b> & Co.")
    );
    assert!(!content.html.contains("<b>ACME"));
    assert!(
        content
            .html
            .contains("&lt;b&gt;ACME&lt;&#x2f;b&gt; &amp; Co")
    );
    assert!(
        content
            .html
            .contains("<title>[&lt;b&gt;ACME&lt;&#x2f;b&gt; &amp; Co] SMTP test message</title>")
    );
}

#[test]
fn realm_texts_override_the_bundles() {
    let texts = StringMap::from([
        (
            "emailTestSubject".to_owned(),
            "Mail from {0}\r\nBcc: victim@example.com".to_owned(),
        ),
        ("emailTestBody".to_owned(), "<i>It works</i>".to_owned()),
    ]);
    let content = render_for(&realm(), Notice::TestConnection, "en", &texts);

    assert_eq!(
        content.subject.as_str(),
        "Mail from main Bcc: victim@example.com"
    );
    assert_eq!(content.text, "<i>It works</i>");
    assert!(
        content
            .html
            .contains("<p>&lt;i&gt;It works&lt;&#x2f;i&gt;</p>")
    );
}

#[test]
fn unknown_locales_fall_back_to_english() {
    let content = render(Notice::TestConnection, "de");

    assert_eq!(content.subject.as_str(), "[main] SMTP test message");
    assert!(content.html.contains(r#"<html lang="de">"#));
}

#[test]
fn regional_locales_use_their_language() {
    let content = render(Notice::TestConnection, "pl-PL");

    assert_eq!(content.subject.as_str(), "[main] Wiadomość testowa SMTP");
}

#[test]
fn lifespans_use_the_largest_exact_unit_and_plural_forms() {
    let cases = [
        (seconds(30), "en", "This link will expire within 1 minute."),
        (
            minutes(90),
            "en",
            "This link will expire within 90 minutes.",
        ),
        (hours(2), "en", "This link will expire within 2 hours."),
        (days(1), "en", "This link will expire within 1 day."),
        (minutes(1), "pl", "Link wygaśnie za 1 minutę."),
        (minutes(3), "pl", "Link wygaśnie za 3 minuty."),
        (minutes(12), "pl", "Link wygaśnie za 12 minut."),
        (minutes(22), "pl", "Link wygaśnie za 22 minuty."),
        (hours(1), "pl", "Link wygaśnie za 1 godzinę."),
        (days(2), "pl", "Link wygaśnie za 2 dni."),
    ];

    assert_eq!(
        cases.map(|(lifespan, locale, _)| reset_expiration(lifespan, locale)),
        cases.map(|(_, _, expected)| expected.to_owned())
    );
}

#[test]
fn bundles_cover_english_and_polish() {
    assert_eq!(EmailTemplates::built_in().unwrap().locales(), ["en", "pl"]);
}

const NEW_ADDRESS: &str = "jane@new.example";
const UPDATE_EMAIL_SUBJECT: &str = "Confirm your new email for main";
const UPDATE_EMAIL_BODY: &str =
    "To change the email address of your main account to jane@new.example, open the link below.";
const POLISH_UPDATE_EMAIL_SUBJECT: &str = "Potwierdź nowy adres e-mail w main";

#[test]
fn update_email_confirmations_name_the_new_address() {
    let link = Url::parse(LINK).unwrap();
    let render_in = |locale| {
        render(
            Notice::UpdateEmail {
                address: NEW_ADDRESS,
                link: &link,
                lifespan: minutes(5),
            },
            locale,
        )
    };
    let english = render_in(ENGLISH);
    assert_eq!(english.subject.as_str(), UPDATE_EMAIL_SUBJECT);
    assert!(english.text.contains(UPDATE_EMAIL_BODY), "{}", english.text);
    assert!(english.text.contains(LINK));
    assert!(
        english
            .html
            .contains(&format!(r#"<a href="{ESCAPED_LINK}""#))
    );
    assert_eq!(
        render_in(POLISH).subject.as_str(),
        POLISH_UPDATE_EMAIL_SUBJECT
    );
}

const EVENT_AT: &str = "2026-10-25 14:03 UTC";
const EVENT_FROM: &str = "203.0.113.7";
const CREDENTIAL_UPDATED: &str = "Your webauthn credential was changed on 2026-10-25 14:03 UTC from 203.0.113.7. If this was not you, please contact an administrator.";
const POLISH_LOGIN_ERROR: &str = "Nieudana próba logowania została wykryta na Twoim koncie 2026-10-25 14:03 UTC z nieznanego adresu.";
const LOCKED_OUT: &str = "Your user has been disabled temporarily because of multiple failed attempts on 2026-10-25 14:03 UTC.";

#[test]
fn event_notices_fill_in_the_credential_time_and_address() {
    let updated = EventNotice::UpdateCredential {
        credential: "webauthn".to_owned(),
    };
    let content = render(
        Notice::Event {
            event: &updated,
            at: EVENT_AT,
            from: Some(EVENT_FROM),
        },
        ENGLISH,
    );
    assert_eq!(content.subject.as_str(), "Update credential");
    assert_eq!(content.text.trim(), CREDENTIAL_UPDATED);
    assert!(
        content
            .html
            .contains(&format!("<p>{CREDENTIAL_UPDATED}</p>"))
    );

    let polish = render(
        Notice::Event {
            event: &EventNotice::LoginError,
            at: EVENT_AT,
            from: None,
        },
        POLISH,
    );
    assert_eq!(polish.subject.as_str(), "Błąd logowania");
    assert!(
        polish.text.starts_with(POLISH_LOGIN_ERROR),
        "{}",
        polish.text
    );

    let locked = render(
        Notice::Event {
            event: &EventNotice::TemporaryLockout,
            at: EVENT_AT,
            from: Some(EVENT_FROM),
        },
        ENGLISH,
    );
    assert!(locked.text.starts_with(LOCKED_OUT), "{}", locked.text);
}
