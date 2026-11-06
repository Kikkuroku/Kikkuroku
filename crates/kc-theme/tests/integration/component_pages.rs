use kc_authn::Page;
use kc_authn::component::{ComponentField, ComponentInput, ComponentPage};
use kc_model::{Locale, Realm, RealmId, StringMap, TenantContext, TenantId};
use kc_theme::{Audience, Links, PageRenderer, Theme, View};

const ACTION: &str = "/t/acme/realms/main/login-actions/authenticate?session=1";
const TOKEN: &str = "t0ken";

fn render(page: &Page) -> String {
    let realm = Realm::new(
        RealmId::generate(),
        TenantContext::new(TenantId::generate()),
        "main".parse().unwrap(),
    );
    let locale = Locale::parse("en").unwrap();
    let view = View::Flow {
        page,
        action: ACTION,
        token: TOKEN,
        links: Links::default(),
    };
    Theme::built_in()
        .unwrap()
        .render(
            view,
            Audience::of_realm(&realm, &locale, &StringMap::new(), "/resources"),
            "n0nce",
        )
        .unwrap()
}

fn field(name: &str, input: ComponentInput) -> ComponentField {
    ComponentField {
        name: name.to_owned(),
        label: format!("{name} <b>label</b>"),
        input,
        required: true,
        value: None,
    }
}

#[test]
fn component_pages_show_their_texts_escaped_with_typed_fields() {
    let page = Page::Component(ComponentPage {
        title: "Confirm <i>it</i>".to_owned(),
        message: Some("Wrong code".to_owned()),
        error: true,
        fields: vec![
            field("code", ComponentInput::Code),
            field(
                "channel",
                ComponentInput::Select(vec![
                    ("sms".to_owned(), "Text".to_owned()),
                    ("call".to_owned(), "Call".to_owned()),
                ]),
            ),
            ComponentField {
                value: Some("on".to_owned()),
                required: false,
                ..field("remember", ComponentInput::Checkbox)
            },
        ],
        submit: "Check".to_owned(),
    });
    let html = render(&page);
    assert!(
        html.contains("<h2>Confirm &lt;i&gt;it&lt;&#x2f;i&gt;</h2>"),
        "{html}"
    );
    assert!(
        html.contains(r#"<p class="alert" role="alert">Wrong code</p>"#),
        "{html}"
    );
    assert!(!html.contains("<b>label</b>"), "labels are escaped");
    assert!(
        html.contains(r#"name="form_token" value="t0ken""#),
        "{html}"
    );
    assert!(
        html.contains(r#"name="code" type="text" value="" inputmode="numeric" autocomplete="one-time-code" required autofocus>"#),
        "{html}"
    );
    assert!(
        html.contains(r#"<option value="sms">Text</option><option value="call">Call</option>"#),
        "{html}"
    );
    assert!(
        html.contains(r#"<input type="checkbox" name="remember" value="on" checked>"#),
        "{html}"
    );
    assert!(
        html.contains("<button type=\"submit\">Check</button>"),
        "{html}"
    );
}

#[test]
fn messages_that_are_not_errors_are_not_alerts() {
    let page = Page::Component(ComponentPage {
        title: "Approve".to_owned(),
        message: Some("Open the app".to_owned()),
        error: false,
        fields: Vec::new(),
        submit: "Done".to_owned(),
    });
    let html = render(&page);
    assert!(html.contains("<p>Open the app</p>"), "{html}");
    assert!(!html.contains("role=\"alert\""), "{html}");
}
