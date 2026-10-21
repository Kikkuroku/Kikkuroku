use kc_authn::{Message, Page};
use kc_model::{Locale, Realm, RealmId, StringMap, TenantContext, TenantId};
use kc_theme::{Audience, PageRenderer, Theme, View};
use url::Url;

const ACTION: &str = "/t/acme/realms/main/login-actions/authenticate?session=1";

fn realm() -> Realm {
    Realm::new(
        RealmId::generate(),
        TenantContext::new(TenantId::generate()),
        "main".parse().unwrap(),
    )
}

/// Undoes the slash escaping minijinja applies inside attribute values.
fn unescape_slashes(html: &str) -> String {
    html.replace("&#x2f;", "/")
}

fn render(view: View<'_>, locale: &str, texts: &StringMap) -> String {
    let realm = realm();
    let locale = Locale::parse(locale).unwrap();
    Theme::built_in()
        .unwrap()
        .render(
            view,
            Audience {
                realm: &realm,
                locale: &locale,
                texts,
            },
        )
        .map(|html| unescape_slashes(&html))
        .unwrap()
}

#[test]
fn login_pages_are_localized_and_escaped() {
    let page = Page::Login {
        username: Some("<script>alert(1)</script>".to_owned()),
        message: Some(Message::InvalidCredentials),
    };
    let html = render(
        View::Flow {
            page: &page,
            action: ACTION,
        },
        "pl",
        &StringMap::new(),
    );
    assert!(html.contains("Zaloguj się na swoje konto"));
    assert!(html.contains("Nieprawidłowa nazwa użytkownika lub hasło."));
    assert!(!html.contains("<script>alert(1)</script>"));
    assert!(html.contains("&lt;script&gt;"));
    assert!(html.contains(r#"action="/t/acme/realms/main/login-actions/authenticate?session=1""#));
}

#[test]
fn realm_texts_override_the_theme() {
    let page = Page::Login {
        username: None,
        message: None,
    };
    let texts = StringMap::from([("loginTitle".to_owned(), "Welcome to ACME".to_owned())]);
    let html = render(
        View::Flow {
            page: &page,
            action: ACTION,
        },
        "en",
        &texts,
    );
    assert!(html.contains("Welcome to ACME"));
}

#[test]
fn unknown_locales_fall_back_to_english() {
    let html = render(View::LoggedOut, "de", &StringMap::new());
    assert!(html.contains("You have been signed out."));
}

#[test]
fn form_post_responses_carry_escaped_fields() {
    let action = Url::parse("https://app.example/callback").unwrap();
    let fields = [
        ("code".to_owned(), "abc".to_owned()),
        ("state".to_owned(), r#""><img src=x>"#.to_owned()),
    ];
    let html = render(
        View::FormPost {
            action: &action,
            fields: &fields,
        },
        "en",
        &StringMap::new(),
    );
    assert!(html.contains(r#"action="https://app.example/callback""#));
    assert!(html.contains(r#"name="code" value="abc""#));
    assert!(!html.contains("<img src=x>"));
}

#[test]
fn the_form_post_script_hash_matches_the_script() {
    let digest = kc_crypto::s256_challenge(kc_theme::FORM_POST_SCRIPT)
        .replace('-', "+")
        .replace('_', "/");
    let padding = "=".repeat((4 - digest.len() % 4) % 4);
    assert_eq!(
        kc_theme::FORM_POST_SCRIPT_HASH,
        format!("'sha256-{digest}{padding}'")
    );
}

#[test]
fn totp_setup_shows_a_qr_code() {
    let page = Page::ConfigureTotp {
        secret: kc_model::Secret::new("JBSWY3DPEHPK3PXP"),
        provisioning_uri: "otpauth://totp/acme:jane?secret=JBSWY3DPEHPK3PXP".to_owned(),
        message: None,
    };
    let html = render(
        View::Flow {
            page: &page,
            action: ACTION,
        },
        "en",
        &StringMap::new(),
    );
    assert!(html.contains("<svg"));
}
