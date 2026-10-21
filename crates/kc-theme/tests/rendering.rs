use kc_authn::{Message, Page};
use kc_model::{Locale, Realm, RealmId, StringMap, TenantContext, TenantId};
use kc_theme::{Audience, Links, PageRenderer, Theme, View};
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
        passkey: None,
    };
    let html = render(
        View::Flow {
            page: &page,
            action: ACTION,
            links: Links::default(),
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
        passkey: None,
    };
    let texts = StringMap::from([("loginTitle".to_owned(), "Welcome to ACME".to_owned())]);
    let html = render(
        View::Flow {
            page: &page,
            action: ACTION,
            links: Links::default(),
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
fn logout_confirmation_posts_its_token_back() {
    let html = render(
        View::ConfirmLogout {
            action: "/t/acme/realms/main/login-actions/logout",
            confirmation: "a.b\"c",
        },
        "pl",
        &StringMap::new(),
    );
    assert!(html.contains("Czy chcesz się wylogować?"));
    assert!(html.contains(r#"action="/t/acme/realms/main/login-actions/logout""#));
    assert!(html.contains(r#"name="confirmation" value="a.b&quot;c""#));
}

#[test]
fn frontchannel_logout_loads_every_client_then_continues() {
    let urls = [
        Url::parse("https://web.example/logout?iss=x&sid=1").unwrap(),
        Url::parse("https://shop.example/logout").unwrap(),
    ];
    let redirect = Url::parse("https://web.example/bye?state=s").unwrap();
    let html = render(
        View::FrontchannelLogout {
            urls: &urls,
            redirect: Some(&redirect),
        },
        "en",
        &StringMap::new(),
    );
    assert_eq!(html.matches("<iframe").count(), 2);
    assert!(html.contains(r#"src="https://web.example/logout?iss=x&amp;sid=1""#));
    assert!(html.contains(r#"<a id="next" href="https://web.example/bye?state=s">"#));
    assert!(html.contains(&format!(
        "<script>{}</script>",
        kc_theme::FRONTCHANNEL_LOGOUT_SCRIPT
    )));

    let done = render(
        View::FrontchannelLogout {
            urls: &urls,
            redirect: None,
        },
        "en",
        &StringMap::new(),
    );
    assert!(done.contains("You have been signed out."));
    assert_eq!(done.matches("<iframe").count(), 2);
    assert!(!done.contains("<script>"));
}

/// The CSP source expression of `script`'s SHA-256 hash.
fn script_hash(script: &str) -> String {
    let digest = kc_crypto::s256_challenge(script)
        .replace('-', "+")
        .replace('_', "/");
    let padding = "=".repeat((4 - digest.len() % 4) % 4);
    format!("'sha256-{digest}{padding}'")
}

#[test]
fn script_hashes_match_the_scripts() {
    assert_eq!(
        kc_theme::FORM_POST_SCRIPT_HASH,
        script_hash(kc_theme::FORM_POST_SCRIPT)
    );
    assert_eq!(
        kc_theme::FRONTCHANNEL_LOGOUT_SCRIPT_HASH,
        script_hash(kc_theme::FRONTCHANNEL_LOGOUT_SCRIPT)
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
            links: Links::default(),
        },
        "en",
        &StringMap::new(),
    );
    assert!(html.contains("<svg"));
}
