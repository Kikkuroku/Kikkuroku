//! An operator's files over the built-in theme.

use kc_model::{Locale, Realm, RealmId, StringMap, TenantContext, TenantId};
use kc_theme::vocabulary::asset;
use kc_theme::{Audience, PageRenderer, Theme, ThemeFiles, View};

const RESOURCES: &str = "/t/acme/realms/main/resources";
const LOGGED_OUT: &str = "templates/logged-out.html";
const STYLESHEET: &str = "static/login.css";
const OPERATOR_PAGE: &str = "{% extends \"base.html\" %}{% block content %}<p>See you, {{ realm.title }}.</p>{% endblock %}";
const SEEN: &str = "<p>See you, main.</p>";
const BROKEN: &str = "{% block content %}";
const CSS: &[u8] = b":root { --kc-seed: #0f766e; }";

fn files(entries: &[(&str, &[u8])]) -> ThemeFiles {
    ThemeFiles::from_entries(
        entries
            .iter()
            .map(|(path, content)| ((*path).to_owned(), content.to_vec())),
    )
    .0
}

fn logged_out(theme: &Theme) -> String {
    let realm = Realm::new(
        RealmId::generate(),
        TenantContext::new(TenantId::generate()),
        "main".parse().unwrap(),
    );
    let locale = Locale::parse("en").unwrap();
    theme
        .render(
            View::LoggedOut,
            Audience {
                realm: &realm,
                locale: &locale,
                texts: &StringMap::new(),
                resources: RESOURCES,
            },
            "n0nce",
        )
        .unwrap()
}

#[test]
fn an_operator_template_replaces_the_built_in_one_within_the_built_in_layout() {
    let theme = Theme::with_files(&files(&[(LOGGED_OUT, OPERATOR_PAGE.as_bytes())])).unwrap();
    let html = logged_out(&theme);
    assert!(html.contains(SEEN), "{html}");
    assert!(
        html.contains(r#"class="page""#),
        "the layout is still the built-in one"
    );
    assert!(!logged_out(&Theme::built_in().unwrap()).contains(SEEN));
}

#[test]
fn a_template_that_does_not_parse_makes_no_theme() {
    assert!(Theme::with_files(&files(&[(LOGGED_OUT, BROKEN.as_bytes())])).is_err());
}

#[test]
fn an_operator_stylesheet_comes_at_its_own_digest() {
    let built_in = Theme::built_in().unwrap();
    let theme = Theme::with_files(&files(&[(STYLESHEET, CSS)])).unwrap();
    let replaced = theme.asset(asset::STYLESHEET).unwrap();
    assert_eq!(replaced.content(), CSS);
    assert_ne!(
        replaced.digest(),
        built_in.asset(asset::STYLESHEET).unwrap().digest()
    );
    assert_eq!(
        theme.asset(asset::WEBAUTHN).unwrap().digest(),
        built_in.asset(asset::WEBAUTHN).unwrap().digest(),
        "files the operator leaves stay built in"
    );
}
