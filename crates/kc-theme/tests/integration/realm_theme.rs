//! The realm's typed theme settings on its pages: the layout and the realm's stylesheet.

use kc_model::realm::{ImageSlots, Layout, SeedColor, ThemeSettings};
use kc_model::{
    ImageDigest, ImageSlot, Locale, Realm, RealmId, StringMap, TenantContext, TenantId,
};
use kc_theme::vocabulary::asset;
use kc_theme::{Audience, PageRenderer, RealmStyle, Theme, View};

const RESOURCES: &str = "/t/acme/realms/main/resources";
const NONCE: &str = "n0nce";
const TEAL: &str = "#0f766e";
const SPLIT: &str = r#"data-layout="split""#;
const BACKGROUND: &str = r#"data-layout="background""#;

fn realm(theme: ThemeSettings) -> Realm {
    Realm {
        theme,
        ..Realm::new(
            RealmId::generate(),
            TenantContext::new(TenantId::generate()),
            "main".parse().unwrap(),
        )
    }
}

fn render(realm: &Realm) -> String {
    let locale = Locale::parse("en").unwrap();
    Theme::built_in()
        .unwrap()
        .render(
            View::LoggedOut,
            Audience::of_realm(realm, &locale, &StringMap::new(), RESOURCES),
            NONCE,
        )
        .unwrap()
        .replace("&#x2f;", "/")
}

fn stylesheets(html: &str) -> usize {
    html.matches(r#"<link rel="stylesheet""#).count()
}

#[test]
fn pages_follow_the_split_layout_by_default_with_the_themes_styles_alone() {
    let html = render(&realm(ThemeSettings::default()));
    assert!(html.contains(SPLIT), "{html}");
    assert_eq!(stylesheets(&html), 1);
    assert!(!html.contains(asset::REALM_STYLESHEET));
}

#[test]
fn pages_follow_the_realms_layout_and_load_its_stylesheet_after_the_themes() {
    let theme = ThemeSettings {
        layout: Layout::Background,
        seed: Some(SeedColor::parse(TEAL).unwrap()),
        ..ThemeSettings::default()
    };
    let style = RealmStyle::of(&theme).unwrap();
    let html = render(&realm(theme));

    assert!(html.contains(BACKGROUND), "{html}");
    assert_eq!(stylesheets(&html), 2);
    let realm_link = format!(
        r#"<link rel="stylesheet" href="{RESOURCES}/{}">"#,
        style.path()
    );
    let themes = html.find(asset::STYLESHEET).unwrap();
    let realms = html.find(&realm_link).unwrap();
    assert!(
        themes < realms,
        "the realm's properties win over the theme's"
    );
    assert!(!html.contains("<style"), "no inline styles");
}

#[test]
fn a_logo_stands_in_for_the_realm_s_name_with_the_name_as_its_text() {
    let logo = ImageDigest::parse(&"a".repeat(64)).unwrap();
    let html = render(&realm(
        ThemeSettings::default().with_image(ImageSlot::Logo, Some(logo.clone())),
    ));
    let image = format!(
        r#"<h1><img class="logo" src="{RESOURCES}/{}/logo" alt="main"></h1>"#,
        logo.as_str()
    );
    assert!(html.contains(&image), "{html}");
    assert_eq!(
        stylesheets(&html),
        1,
        "a logo needs no stylesheet of the realm"
    );
}

#[test]
fn the_theme_styles_every_layout_from_tokens() {
    let theme = Theme::built_in().unwrap();
    let css = std::str::from_utf8(theme.asset(asset::STYLESHEET).unwrap().content()).unwrap();
    for layout in [Layout::Centered, Layout::Background, Layout::Minimal] {
        let selector = format!(r#"[data-layout="{}"]"#, layout.as_str());
        assert!(css.contains(&selector), "{selector}");
    }
}

#[test]
fn an_organization_s_page_shows_its_name_and_theme_over_the_realm_s() {
    let realm = realm(ThemeSettings {
        layout: Layout::Background,
        ..ThemeSettings::default()
    });
    let shown = ThemeSettings {
        layout: Layout::Minimal,
        ..realm.theme.clone()
    };
    let locale = Locale::parse("en").unwrap();
    let texts = StringMap::new();
    let html = Theme::built_in()
        .unwrap()
        .render(
            View::LoggedOut,
            Audience {
                theme: &shown,
                name: "Acme",
                ..Audience::of_realm(&realm, &locale, &texts, RESOURCES)
            },
            NONCE,
        )
        .unwrap();
    assert!(html.contains(r#"data-layout="minimal""#), "{html}");
    assert!(html.contains("<h1>Acme</h1>"), "{html}");
}
