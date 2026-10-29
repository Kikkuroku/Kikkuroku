use std::sync::LazyLock;

use kc_model::{
    Client, ClientId, OidcSettings, Prompt, RealmId, ResourceIndicator, TenantContext, TenantId,
};
use kc_oidc::Params;
use kc_oidc::authorize::{AuthorizeError, validate};
use kc_oidc::vocabulary::{param, pkce, response_type};
use url::Url;

const CLIENT: &str = "spa";
const REDIRECT_URI: &str = "https://app.example/cb";
const OTHER_REDIRECT_URI: &str = "https://app.example/other";
const RESOURCE: &str = "https://api.example/orders";

/// A public client with two registered redirect URIs and one allowed resource.
static PUBLIC_CLIENT: LazyLock<Client> = LazyLock::new(|| {
    Client::new(
        ClientId::generate(),
        TenantContext::new(TenantId::generate()).realm(RealmId::generate()),
        CLIENT.parse().expect("a valid client id"),
    )
    .with_oidc(OidcSettings {
        redirect_uris: [REDIRECT_URI, OTHER_REDIRECT_URI]
            .into_iter()
            .map(|uri| Url::parse(uri).expect("a valid URL"))
            .collect(),
        allowed_resources: [ResourceIndicator::parse(RESOURCE).expect("a valid resource")].into(),
        ..OidcSettings::default()
    })
});

/// `data` is the query of an authorization request to a public client.
pub fn authorization_request(data: &[u8]) {
    let pairs: Vec<(String, String)> = url::form_urlencoded::parse(data).into_owned().collect();
    let Ok(params) = Params::parse(pairs) else {
        return;
    };
    let client = &*PUBLIC_CLIENT;
    let registered = |uri: &Url| {
        client
            .oidc()
            .is_some_and(|settings| settings.redirect_uris.contains(uri))
    };
    match validate(Some(client), Vec::new(), &params) {
        Ok(request) => {
            let oidc = request
                .oidc()
                .expect("an authorization request is an OpenID Connect request");
            assert!(
                registered(&oidc.redirect_uri),
                "an unregistered redirect URI passed"
            );
            assert_eq!(
                params.get(param::RESPONSE_TYPE),
                Some(response_type::CODE),
                "a response type other than code passed"
            );
            assert!(
                oidc.code_challenge.is_some()
                    && params.get(param::CODE_CHALLENGE_METHOD) == Some(pkce::S256),
                "a public client passed without an S256 challenge"
            );
            assert!(
                !request.prompt.contains(&Prompt::None) || request.prompt.len() == 1,
                "prompt=none passed with other prompts"
            );
            assert!(
                params.get(param::REQUEST).is_none() && params.get(param::REQUEST_URI).is_none(),
                "a request object passed"
            );
            assert!(
                oidc.resources
                    .iter()
                    .all(|resource| resource.as_str() == RESOURCE),
                "a resource the client may not ask for passed"
            );
        }
        Err(AuthorizeError::Redirect { target, .. }) => assert!(
            registered(&target.redirect_uri),
            "an error was sent to an unregistered redirect URI"
        ),
        Err(AuthorizeError::Show(_)) => {}
    }
}
