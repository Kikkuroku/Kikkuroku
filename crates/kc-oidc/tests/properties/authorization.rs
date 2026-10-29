use kc_model::{Client, ClientId, OidcSettings, RealmId, TenantContext, TenantId};
use kc_oidc::authorize::{AuthorizeError, validate};
use kc_oidc::vocabulary::{param, pkce, response_type};
use kc_oidc::{OAuthErrorKind, Params};
use proptest::prelude::*;
use url::Url;

const CLIENT: &str = "spa";
const REDIRECT_URI: &str = "https://app.example/cb";
const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

fn client() -> Client {
    Client::new(
        ClientId::generate(),
        TenantContext::new(TenantId::generate()).realm(RealmId::generate()),
        CLIENT.parse().unwrap(),
    )
    .with_oidc(OidcSettings {
        redirect_uris: [Url::parse(REDIRECT_URI).unwrap()].into(),
        ..OidcSettings::default()
    })
}

fn params(pairs: &[(&str, &str)]) -> Params {
    Params::parse(
        pairs
            .iter()
            .map(|(name, value)| ((*name).to_owned(), (*value).to_owned())),
    )
    .unwrap()
}

/// A valid code request for the client, redirecting to `redirect_uri`, with `extra` pairs.
fn request(redirect_uri: &str, extra: &[(&str, &str)]) -> Params {
    let base = [
        (param::CLIENT_ID, CLIENT),
        (param::RESPONSE_TYPE, response_type::CODE),
        (param::REDIRECT_URI, redirect_uri),
        (param::CODE_CHALLENGE, CHALLENGE),
        (param::CODE_CHALLENGE_METHOD, pkce::S256),
    ];
    params(
        &base
            .into_iter()
            .chain(extra.iter().copied())
            .collect::<Vec<_>>(),
    )
}

/// Ways to turn the registered redirect URI into another one.
fn altered() -> impl Strategy<Value = String> {
    prop_oneof![
        "[a-z0-9]{1,8}".prop_map(|segment| format!("{REDIRECT_URI}/{segment}")),
        "[a-z0-9]{1,8}".prop_map(|value| format!("{REDIRECT_URI}?next={value}")),
        "[a-z0-9]{1,8}".prop_map(|fragment| format!("{REDIRECT_URI}#{fragment}")),
        Just(format!("{REDIRECT_URI}/")),
        Just(REDIRECT_URI.to_uppercase()),
        Just(REDIRECT_URI.replace("https", "http")),
        "[a-z]{1,8}".prop_map(|label| REDIRECT_URI.replace("app.", &format!("{label}.app."))),
        Just(REDIRECT_URI.replace("example", "example:8443")),
    ]
}

proptest! {
    #[test]
    fn only_the_exact_registered_redirect_uri_is_trusted(redirect_uri in altered()) {
        let client = client();
        let refused = validate(Some(&client), Vec::new(), &request(&redirect_uri, &[]));
        prop_assert!(
            matches!(&refused, Err(AuthorizeError::Show(error))
                if error.kind() == OAuthErrorKind::InvalidRequest),
            "{redirect_uri} was not refused without a redirect: {refused:?}"
        );
    }

    #[test]
    fn state_nonce_and_login_hint_are_kept_as_sent(
        state in "[ -~]{1,32}",
        nonce in "[ -~]{1,32}",
        login_hint in "[ -~]{1,32}",
    ) {
        let client = client();
        let request = validate(
            Some(&client),
            Vec::new(),
            &request(
                REDIRECT_URI,
                &[
                    (param::STATE, &state),
                    (param::NONCE, &nonce),
                    (param::LOGIN_HINT, &login_hint),
                ],
            ),
        )
        .unwrap();
        prop_assert_eq!(request.oidc().unwrap().state.as_deref(), Some(state.as_str()));
        prop_assert_eq!(request.oidc().unwrap().nonce.as_deref(), Some(nonce.as_str()));
        prop_assert_eq!(request.login_hint.as_deref(), Some(login_hint.as_str()));
        prop_assert_eq!(request.oidc().unwrap().redirect_uri.as_str(), REDIRECT_URI);
    }

    #[test]
    fn errors_after_the_redirect_uri_go_back_to_it(
        response_type in "[a-z_ ]{0,12}",
        method in prop_oneof![Just(String::new()), Just(pkce::S256.to_owned()), "[a-z0-9]{1,6}"],
    ) {
        let client = client();
        let pairs = [
            (param::CLIENT_ID, CLIENT),
            (param::RESPONSE_TYPE, response_type.as_str()),
            (param::REDIRECT_URI, REDIRECT_URI),
            (param::CODE_CHALLENGE, CHALLENGE),
            (param::CODE_CHALLENGE_METHOD, method.as_str()),
        ];
        match validate(Some(&client), Vec::new(), &params(&pairs)) {
            Ok(_) => prop_assert!(
                response_type == response_type::CODE && method == pkce::S256,
                "only code requests with S256 pass"
            ),
            Err(AuthorizeError::Redirect { target, .. }) => {
                prop_assert_eq!(target.redirect_uri.as_str(), REDIRECT_URI);
            }
            Err(AuthorizeError::Show(error)) => {
                return Err(TestCaseError::fail(format!(
                    "a trusted redirect URI was not used: {error:?}"
                )));
            }
        }
    }
}
