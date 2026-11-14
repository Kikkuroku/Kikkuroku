use kc_authn::{
    AuthenticatorChoice, ConsentLasting, CredentialChoice, FieldGroup, FieldInput, FieldOption,
    FormField, Message, Page,
};
use kc_crypto::webauthn::{Challenge, CreationOptions, RelyingParty, RequestOptions, UserEntity};
use kc_model::realm::{InputKind, WebAuthnPolicy};
use kc_model::{
    CredentialId, FlowStepId, Locale, Realm, RealmId, Secret, StringMap, TenantContext, TenantId,
};
use kc_theme::vocabulary::asset;
use kc_theme::{Audience, Links, Next, PageRenderer, Theme, View};
use url::Url;

const ACTION: &str = "/t/acme/realms/main/login-actions/authenticate?session=1";
const NONCE: &str = "n0nce";
const NONCED_SCRIPT: &str = r#"<script nonce="n0nce">"#;
const RESOURCES: &str = "/t/acme/realms/main/resources";

const TOKEN: &str = "t0ken";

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
            Audience::of_realm(&realm, &locale, texts, RESOURCES),
            NONCE,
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
            token: TOKEN,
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
    let theme = Theme::built_in().unwrap();
    let stylesheet = theme.asset(asset::STYLESHEET).unwrap();
    assert!(
        html.contains(&format!(
            r#"<link rel="stylesheet" href="{RESOURCES}/{}">"#,
            stylesheet.path()
        )),
        "the theme's styles come from the realm's resources, by digest"
    );
    assert!(!html.contains("<style"), "no inline styles");
}

/// Whether `word` spells a length or a duration (`1px`, `0.5rem`, `90ms`) or a hex color.
fn literal(word: &str) -> bool {
    let word = word.trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '#' && c != '.');
    let hex = word.strip_prefix('#').is_some_and(|digits| {
        matches!(digits.len(), 3 | 4 | 6 | 8) && digits.chars().all(|c| c.is_ascii_hexdigit())
    });
    let measured = ["px", "rem", "em", "ms"].iter().any(|unit| {
        word.strip_suffix(unit).is_some_and(|number| {
            !number.is_empty() && number.chars().all(|c| c.is_ascii_digit() || c == '.')
        })
    });
    hex || measured
}

#[test]
fn every_design_value_of_the_stylesheet_is_a_token() {
    let theme = Theme::built_in().unwrap();
    let css = std::str::from_utf8(theme.asset(asset::STYLESHEET).unwrap().content()).unwrap();
    let rules = css.split("@layer kc.base").nth(1).unwrap();
    let literals: Vec<&str> = rules
        .lines()
        .filter(|line| !line.trim_start().starts_with("@media"))
        .flat_map(str::split_whitespace)
        .filter(|word| literal(word))
        .collect();
    assert!(
        literals.is_empty(),
        "values outside the tokens: {literals:?}"
    );
    assert!(css.contains("@layer kc.tokens, kc.base, kc.components;"));
}

#[test]
fn assets_are_addressed_by_a_digest_of_their_content() {
    let theme = Theme::built_in().unwrap();
    let stylesheet = theme.asset(asset::STYLESHEET).unwrap();
    let script = theme.asset(asset::WEBAUTHN).unwrap();
    assert_eq!(stylesheet.media_type(), kc_media::MediaType::Css);
    assert_eq!(script.media_type(), kc_media::MediaType::JavaScript);
    let digest: String = kc_crypto::sha256_hex(stylesheet.content())
        .chars()
        .take(16)
        .collect();
    assert_eq!(stylesheet.digest(), digest);
    assert_eq!(
        stylesheet.path(),
        format!("{}/login.css", stylesheet.digest())
    );
    assert_ne!(stylesheet.digest(), script.digest());
    assert!(theme.asset("missing.css").is_none());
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
            token: TOKEN,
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
            next: Some(Next::Redirect(&redirect)),
        },
        "en",
        &StringMap::new(),
    );
    assert_eq!(html.matches("<iframe").count(), 2);
    assert!(html.contains(r#"src="https://web.example/logout?iss=x&amp;sid=1""#));
    assert!(html.contains(r#"<a id="next" href="https://web.example/bye?state=s">"#));
    assert!(html.contains(&format!(
        "{NONCED_SCRIPT}{}</script>",
        kc_theme::FRONTCHANNEL_LOGOUT_SCRIPT
    )));

    let fields = [("SAMLResponse".to_owned(), "PHA+".to_owned())];
    let posting = render(
        View::FrontchannelLogout {
            urls: &urls,
            next: Some(Next::Post {
                action: &redirect,
                fields: &fields,
            }),
        },
        "en",
        &StringMap::new(),
    );
    assert!(posting.contains(r#"<form method="post" action="https://web.example/bye?state=s">"#));
    assert!(posting.contains(r#"<input type="hidden" name="SAMLResponse" value="PHA+">"#));
    assert!(!posting.contains(r#"id="next""#));
    assert!(posting.contains(&format!(
        "{NONCED_SCRIPT}{}</script>",
        kc_theme::FRONTCHANNEL_LOGOUT_FORM_SCRIPT
    )));

    let done = render(
        View::FrontchannelLogout {
            urls: &urls,
            next: None,
        },
        "en",
        &StringMap::new(),
    );
    assert!(done.contains("You have been signed out."));
    assert_eq!(done.matches("<iframe").count(), 2);
    assert!(!done.contains("<script"));
}

fn relying_party() -> RelyingParty {
    RelyingParty::new(
        &WebAuthnPolicy::default(),
        &Url::parse("https://idp.example").unwrap(),
    )
    .unwrap()
}

fn request_options() -> RequestOptions {
    RequestOptions::new(
        &WebAuthnPolicy::default(),
        &relying_party(),
        &Challenge::generate().unwrap(),
        Vec::new(),
    )
}

/// The decoded value of the `data-options` attribute.
fn data_options(html: &str) -> serde_json::Value {
    let start = html.find(r#"data-options=""#).unwrap() + r#"data-options=""#.len();
    let end = start + html[start..].find('"').unwrap();
    let decoded = html[start..end]
        .replace("&quot;", "\"")
        .replace("&#x27;", "'")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&amp;", "&");
    serde_json::from_str(&decoded).unwrap()
}

fn flow(page: &Page) -> String {
    render(
        View::Flow {
            page,
            action: ACTION,
            token: TOKEN,
            links: Links::default(),
        },
        "en",
        &StringMap::new(),
    )
}

#[test]
fn webauthn_pages_carry_their_options_and_the_script() {
    let options = request_options();
    let authenticate = Page::SecurityKey {
        options: Box::new(options.clone()),
        message: Some(Message::InvalidWebAuthn),
    };
    let html = flow(&authenticate);
    assert!(html.contains("Use your security key"));
    assert!(html.contains("could not be verified"));
    assert!(html.contains(r#"data-mode="get""#));
    assert_eq!(data_options(&html), serde_json::to_value(&options).unwrap());
    let script = Theme::built_in()
        .unwrap()
        .asset(asset::WEBAUTHN)
        .unwrap()
        .path();
    assert!(html.contains(&format!(
        r#"<script src="{RESOURCES}/{script}" nonce="n0nce"></script>"#
    )));

    let creation = CreationOptions::new(
        &WebAuthnPolicy::passwordless(),
        &relying_party(),
        UserEntity::new(b"user", "jane", "Jane \"<Doe>\""),
        &Challenge::generate().unwrap(),
        Vec::new(),
    );
    let register = Page::RegisterPasskey {
        options: Box::new(creation.clone()),
        message: None,
    };
    let html = flow(&register);
    assert!(html.contains("Create a passkey"));
    assert!(html.contains(r#"data-mode="create""#));
    assert!(html.contains(r#"name="attestationObject""#));
    assert_eq!(
        data_options(&html),
        serde_json::to_value(&creation).unwrap()
    );
    assert!(!html.contains("<Doe>"));
}

#[test]
fn login_pages_offer_passkey_autofill_only_when_asked() {
    let with = Page::Login {
        username: None,
        message: None,
        passkey: Some(Box::new(request_options())),
    };
    let html = flow(&with);
    assert!(html.contains(r#"autocomplete="username webauthn""#));
    assert!(html.contains(r#"data-mode="conditional""#));
    let without = Page::Username {
        username: None,
        message: None,
        passkey: None,
    };
    let html = flow(&without);
    assert!(!html.contains("webauthn"));
    assert!(!html.contains("<script"));
}

#[test]
fn recovery_codes_are_listed_with_a_confirmation() {
    let page = Page::ConfigureRecoveryCodes {
        codes: vec![
            Secret::new("ABCD-EFGH-IJKL-MNOP"),
            Secret::new("QRST-UVWX-YZ23-4567"),
        ],
        message: Some(Message::RecoveryCodesNotSaved),
    };
    let html = render(
        View::Flow {
            page: &page,
            action: ACTION,
            token: TOKEN,
            links: Links::default(),
        },
        "pl",
        &StringMap::new(),
    );
    assert!(html.contains("<code>ABCD-EFGH-IJKL-MNOP</code>"));
    assert!(html.contains("<code>QRST-UVWX-YZ23-4567</code>"));
    assert!(html.contains(r#"name="recoveryCodesSaved""#));
    assert!(html.contains("Potwierdź, że zapisałeś kody."));
    let input = flow(&Page::RecoveryCode {
        message: Some(Message::InvalidRecoveryCode),
    });
    assert!(input.contains(r#"name="recoveryCodeInput""#));
    assert!(input.contains("Invalid recovery code."));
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
            token: TOKEN,
            links: Links::default(),
        },
        "en",
        &StringMap::new(),
    );
    assert!(html.contains("<svg"));
}

#[test]
fn joining_an_organization_names_it_and_posts_the_answer() {
    let page = Page::JoinOrganization {
        organization: "Acme <Rockets>".to_owned(),
    };
    let html = render(
        View::Flow {
            page: &page,
            action: ACTION,
            token: TOKEN,
            links: Links::default(),
        },
        "pl",
        &StringMap::new(),
    );
    assert!(html.contains("Dołącz do Acme &lt;Rockets&gt;"));
    assert!(html.contains(r#"name="join" value="accept""#));
    assert!(html.contains(r#"name="join" value="decline""#));
    assert!(!html.contains("Acme <Rockets>"));
}

#[test]
fn choosing_an_organization_offers_each_of_them() {
    let page = Page::SelectOrganization {
        organizations: vec![
            kc_authn::OrganizationChoice {
                alias: "acme".to_owned(),
                name: "Acme <Rockets>".to_owned(),
            },
            kc_authn::OrganizationChoice {
                alias: "globex".to_owned(),
                name: "Globex".to_owned(),
            },
        ],
    };
    let html = flow(&page);
    assert!(html.contains("Choose an organization"));
    assert!(html.contains(
        r#"name="organization" value="acme" class="secondary">Acme &lt;Rockets&gt;</button>"#
    ));
    assert!(
        html.contains(r#"name="organization" value="globex" class="secondary">Globex</button>"#)
    );
}

const TOKEN_FIELD: &str = r#"<input type="hidden" name="form_token" value="t0ken">"#;
const RESTART_BUTTON: &str = r#"name="restart""#;
const USERNAME: &str = "jane";

#[test]
fn flow_forms_carry_the_page_token_and_known_users_may_restart() {
    let page = Page::Password {
        username: USERNAME.to_owned(),
        message: None,
    };
    let view = |links: Links<'static>| View::Flow {
        page: &page,
        action: ACTION,
        token: TOKEN,
        links,
    };
    let known = render(
        view(Links {
            restart: true,
            ..Links::default()
        }),
        "en",
        &StringMap::new(),
    );
    assert_eq!(known.matches(TOKEN_FIELD).count(), 2, "{known}");
    assert!(known.contains(RESTART_BUTTON));
    assert!(known.contains("Restart login"));

    let plain = render(view(Links::default()), "en", &StringMap::new());
    assert_eq!(plain.matches(TOKEN_FIELD).count(), 1);
    assert!(!plain.contains(RESTART_BUTTON));
}

const PHONE: &str = "Phone";
const RADIO: &str = "name=\"selected_credential\"";

#[test]
fn otp_pages_offer_the_user_s_authenticators() {
    let first = CredentialId::generate();
    let phone = CredentialId::generate();
    let page = Page::Otp {
        credentials: vec![
            CredentialChoice {
                id: first,
                label: None,
            },
            CredentialChoice {
                id: phone,
                label: Some(PHONE.to_owned()),
            },
        ],
        selected: Some(phone),
        message: None,
    };
    let html = flow(&page);
    assert!(
        html.contains(&format!(r#"value="{phone}" checked>{PHONE}"#)),
        "{html}"
    );
    assert!(html.contains(&format!(r#"value="{first}">Authenticator 1"#)));

    let single = flow(&Page::Otp {
        credentials: Vec::new(),
        selected: Some(first),
        message: None,
    });
    assert!(!single.contains(RADIO));
}

const TRY_ANOTHER_WAY: &str = r#"name="try_another_way""#;

#[test]
fn pages_offer_other_ways_and_list_them() {
    let otp = Page::Otp {
        credentials: Vec::new(),
        selected: None,
        message: None,
    };
    let offering = render(
        View::Flow {
            page: &otp,
            action: ACTION,
            token: TOKEN,
            links: Links {
                another_way: true,
                ..Links::default()
            },
        },
        "en",
        &StringMap::new(),
    );
    assert!(offering.contains(TRY_ANOTHER_WAY));
    assert!(offering.contains("Try another way"));
    assert!(!flow(&otp).contains(TRY_ANOTHER_WAY));

    let step = FlowStepId::generate();
    let listed = flow(&Page::SelectAuthenticator {
        options: vec![AuthenticatorChoice {
            step,
            label: kc_authn::vocabulary::label::RECOVERY_CODE,
        }],
    });
    assert!(listed.contains(&format!(
        r#"name="authenticator" value="{step}" class="secondary">Recovery code</button>"#
    )));
    assert!(listed.contains(TOKEN_FIELD));
}

const CONTACT: &str = "contact";
const CONTACT_HEADER: &str = "Contact";
const CONTACT_DESCRIPTION: &str = "How to reach you";
const HELP_KEY: &str = "addressHelp";
const HELP_REFERENCE: &str = "${addressHelp}";
const HELP_TEXT: &str = "Where letters reach you";
const PLACEHOLDER: &str = "Street, city";
const FEMALE: &str = "f";
const FEMALE_LABEL: &str = "Female";
const MALE: &str = "m";

fn profile_field(name: &str, input: FieldInput, group: Option<FieldGroup>) -> FormField {
    FormField {
        name: name.to_owned(),
        label: Some(name.to_owned()),
        required: false,
        value: None,
        input,
        group,
    }
}

fn options() -> Vec<FieldOption> {
    vec![
        FieldOption {
            value: FEMALE.to_owned(),
            label: Some(FEMALE_LABEL.to_owned()),
        },
        FieldOption {
            value: MALE.to_owned(),
            label: None,
        },
    ]
}

#[test]
fn profile_fields_render_their_input_kind_options_and_group() {
    let contact = FieldGroup {
        name: CONTACT.to_owned(),
        header: Some(CONTACT_HEADER.to_owned()),
        description: Some(CONTACT_DESCRIPTION.to_owned()),
    };
    let address = profile_field(
        "address",
        FieldInput {
            kind: InputKind::Textarea,
            placeholder: Some(PLACEHOLDER.to_owned()),
            helper_text_after: Some(HELP_REFERENCE.to_owned()),
            ..FieldInput::default()
        },
        Some(contact.clone()),
    );
    let gender = FormField {
        value: Some(FEMALE.to_owned()),
        ..profile_field(
            "gender",
            FieldInput {
                kind: InputKind::Select,
                options: options(),
                ..FieldInput::default()
            },
            Some(contact),
        )
    };
    let size = profile_field(
        "size",
        FieldInput {
            kind: InputKind::SelectRadioButtons,
            options: options(),
            ..FieldInput::default()
        },
        None,
    );
    let birthday = profile_field(
        "birthday",
        FieldInput {
            kind: InputKind::Date,
            ..FieldInput::default()
        },
        None,
    );
    let empty_select = profile_field(
        "team",
        FieldInput {
            kind: InputKind::Select,
            ..FieldInput::default()
        },
        None,
    );
    let page = Page::UpdateProfile {
        attributes: vec![address, gender, size, birthday, empty_select],
        errors: Vec::new(),
    };
    let html = render(
        View::Flow {
            page: &page,
            action: ACTION,
            token: TOKEN,
            links: Links::default(),
        },
        "en",
        &StringMap::from([(HELP_KEY.to_owned(), HELP_TEXT.to_owned())]),
    );

    assert_eq!(
        html.matches(CONTACT_HEADER).count(),
        1,
        "one header per run of the group"
    );
    assert!(html.contains(CONTACT_DESCRIPTION));
    assert!(html.contains(r#"<textarea id="address" name="address" placeholder="Street, city">"#));
    assert!(
        html.contains(HELP_TEXT),
        "references resolve to the realm's texts"
    );
    assert!(html.contains(r#"<option value="f" selected>Female</option>"#));
    assert!(html.contains(r#"<option value="m">m</option>"#));
    assert!(
        html.contains(r#"<option value=""></option>"#),
        "optional selects can stay empty"
    );
    assert!(html.contains(r#"type="radio" name="size" value="m""#));
    assert!(html.contains(r#"name="birthday" type="date""#));
    assert!(
        html.contains(r#"name="team" type="text""#),
        "a select without options asks for text"
    );
}

#[test]
fn consent_pages_warn_about_clients_no_administrator_reviewed() {
    let consent = |message| Page::Consent {
        client: "Gadget".to_owned(),
        scopes: vec!["Your profile".to_owned()],
        resources: Vec::new(),
        lasting: ConsentLasting::Session,
        message,
    };
    let warned = flow(&consent(Some(Message::UnreviewedClient)));
    assert!(warned.contains(
        r#"<p class="alert" role="alert">No administrator has reviewed this application"#
    ));
    assert!(warned.contains("Gadget wants to access:"));
    let reviewed = flow(&consent(None));
    assert!(!reviewed.contains("No administrator has reviewed"));
}

#[test]
fn consent_pages_name_the_services_and_how_long_access_lasts() {
    let offline = Page::Consent {
        client: "Gadget".to_owned(),
        scopes: vec!["Offline access".to_owned()],
        resources: vec!["https://api.example.com/".to_owned()],
        lasting: ConsentLasting::UntilRevoked,
        message: None,
    };
    let html = flow(&offline);
    assert!(
        html.contains("<li><code>https://api.example.com/</code></li>"),
        "{html}"
    );
    assert!(html.contains("until you revoke it"));
    let online = Page::Consent {
        client: "Gadget".to_owned(),
        scopes: vec!["Your profile".to_owned()],
        resources: Vec::new(),
        lasting: ConsentLasting::Session,
        message: None,
    };
    let html = flow(&online);
    assert!(!html.contains("At these services"));
    assert!(html.contains("while you stay signed in"));
}
