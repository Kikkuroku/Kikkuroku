use std::collections::BTreeMap;

use kc_model::GrantType;
use serde_json::Value;

use super::KcClient;
use super::encryption::encryption_attributes;
use crate::json::{members, present, reversed, strings, text, translated};
use crate::vocabulary::{attribute, client, param};

/// Keycloak's view of a native client; SAML clients show their protocol and no OpenID
/// Connect settings.
pub(super) fn to_keycloak(native: &Value, scope_names: &BTreeMap<String, String>) -> KcClient {
    if native[client::SAML].is_object() {
        return KcClient {
            id: text(&native[client::ID]),
            client_id: text(&native[param::CLIENT_ID]),
            name: text(&native[client::NAME]),
            description: text(&native[client::DESCRIPTION]),
            enabled: native[client::ENABLED].as_bool(),
            protocol: Some(client::SAML_PROTOCOL.to_owned()),
            ..KcClient::default()
        };
    }
    let oidc = &native[client::OIDC];
    let grants = strings(&oidc[client::GRANT_TYPES]);
    let has = |grant: GrantType| granted(&grants, grant);
    KcClient {
        id: text(&native[client::ID]),
        client_id: text(&native[param::CLIENT_ID]),
        name: text(&native[client::NAME]),
        description: text(&native[client::DESCRIPTION]),
        enabled: native[client::ENABLED].as_bool(),
        public_client: Some(native[client::AUTHENTICATION][client::METHOD] == client::PUBLIC),
        secret: None,
        standard_flow_enabled: Some(has(GrantType::AuthorizationCode)),
        service_accounts_enabled: Some(has(GrantType::ClientCredentials)),
        direct_access_grants_enabled: Some(false),
        consent_required: native[client::CONSENT_REQUIRED].as_bool(),
        full_scope_allowed: native[client::FULL_SCOPE_ALLOWED].as_bool(),
        redirect_uris: Some(strings(&oidc[client::REDIRECT_URIS])),
        web_origins: Some(strings(&oidc[client::WEB_ORIGINS])),
        root_url: text(&native[client::ROOT_URL]),
        base_url: text(&native[client::HOME_URL]),
        protocol: Some(client::OPENID_CONNECT.to_owned()),
        default_client_scopes: Some(bound_scopes(native, client::DEFAULT, scope_names)),
        optional_client_scopes: Some(bound_scopes(native, client::OPTIONAL, scope_names)),
        attributes: Some(keycloak_attributes(oidc, &grants)),
    }
}

fn granted(grants: &[String], grant: GrantType) -> bool {
    grants.iter().any(|name| name == grant.as_str())
}

/// The names of the client scopes bound to `native` as `binding`.
fn bound_scopes(
    native: &Value,
    binding: &str,
    scope_names: &BTreeMap<String, String>,
) -> Vec<String> {
    members(&native[client::CLIENT_SCOPES])
        .into_iter()
        .filter(|(_, kind)| kind.as_str() == Some(binding))
        .filter_map(|(id, _)| scope_names.get(&id).cloned())
        .collect()
}

/// The Keycloak client attributes standing for native OIDC settings.
fn keycloak_attributes(oidc: &Value, grants: &[String]) -> BTreeMap<String, String> {
    let lifespan = oidc[client::ACCESS_TOKEN_LIFESPAN]
        .as_u64()
        .map(|seconds| seconds.to_string());
    let exchanged_refresh_tokens = oidc[client::EXCHANGED_REFRESH_TOKENS]
        .as_str()
        .and_then(|native| translated(&reversed(&attribute::EXCHANGED_REFRESH_TOKEN_MODES), native))
        .map(str::to_owned);
    present(
        [
            (attribute::ACCESS_TOKEN_LIFESPAN, lifespan),
            (
                attribute::EXCHANGED_REFRESH_TOKENS,
                exchanged_refresh_tokens,
            ),
            (
                attribute::DEVICE_GRANT,
                Some(granted(grants, GrantType::DeviceCode).to_string()),
            ),
            (
                attribute::DPOP_BOUND_ACCESS_TOKENS,
                oidc[client::REQUIRE_DPOP]
                    .as_bool()
                    .map(|required| required.to_string()),
            ),
            (
                attribute::CERTIFICATE_BOUND_ACCESS_TOKENS,
                oidc[client::REQUIRE_CERTIFICATE_BINDING]
                    .as_bool()
                    .map(|required| required.to_string()),
            ),
            (
                attribute::REQUEST_OBJECT_REQUIRED,
                oidc[client::REQUEST_OBJECTS][client::REQUIRED]
                    .as_bool()
                    .map(|required| {
                        if required {
                            attribute::REQUEST_OR_REQUEST_URI
                        } else {
                            attribute::NOT_REQUIRED
                        }
                        .to_owned()
                    }),
            ),
            (
                attribute::AUTHORIZATION_SIGNED_RESPONSE_ALG,
                oidc[client::AUTHORIZATION_RESPONSE_ALGORITHM]
                    .as_str()
                    .map(str::to_owned),
            ),
            (
                attribute::REQUEST_OBJECT_SIGNATURE_ALG,
                Some(
                    oidc[client::REQUEST_OBJECTS][client::SIGNING_ALGORITHM]
                        .as_str()
                        .unwrap_or(attribute::ANY_ALGORITHM)
                        .to_owned(),
                ),
            ),
            (
                attribute::TOKEN_EXCHANGE,
                Some(granted(grants, GrantType::TokenExchange).to_string()),
            ),
            (
                attribute::CIBA_GRANT,
                Some(granted(grants, GrantType::Ciba).to_string()),
            ),
            (
                attribute::CIBA_DELIVERY_MODE,
                oidc[client::CIBA][client::DELIVERY_MODE]
                    .as_str()
                    .map(str::to_owned),
            ),
            (
                attribute::CIBA_NOTIFICATION_ENDPOINT,
                oidc[client::CIBA][client::NOTIFICATION_ENDPOINT]
                    .as_str()
                    .map(str::to_owned),
            ),
            (
                attribute::JWT_AUTHORIZATION_GRANT,
                Some(granted(grants, GrantType::JwtBearer).to_string()),
            ),
            (
                attribute::JWT_AUTHORIZATION_GRANT_PROVIDERS,
                Some(strings(&oidc[client::ASSERTION_PROVIDERS]))
                    .filter(|aliases| !aliases.is_empty())
                    .map(|aliases| aliases.join(attribute::LIST_SEPARATOR)),
            ),
            (
                attribute::POST_LOGOUT_REDIRECT_URIS,
                Some(post_logout_attribute(oidc)),
            ),
        ]
        .into_iter()
        .chain(stored_token_attributes(oidc))
        .chain(encryption_attributes(oidc)),
    )
    .map(|(name, value)| (name.to_owned(), value))
    .collect()
}

/// Keycloak's `external.token.*`: on when the client may retrieve tokens of any provider.
fn stored_token_attributes(oidc: &Value) -> [(&'static str, Option<String>); 2] {
    let providers =
        Some(strings(&oidc[client::STORED_TOKEN_PROVIDERS])).filter(|aliases| !aliases.is_empty());
    [
        (
            attribute::EXTERNAL_TOKEN,
            Some(providers.is_some().to_string()),
        ),
        (
            attribute::EXTERNAL_TOKEN_PROVIDERS,
            providers.map(|aliases| aliases.join(attribute::LIST_SEPARATOR)),
        ),
    ]
}

/// Keycloak's `post.logout.redirect.uris`: `+` for the redirect URIs, then the listed ones.
fn post_logout_attribute(oidc: &Value) -> String {
    let also = (oidc[client::POST_LOGOUT_REDIRECTS] == client::ALSO_REDIRECT_URIS)
        .then(|| attribute::SAME_AS_REDIRECT_URIS.to_owned());
    also.into_iter()
        .chain(strings(&oidc[client::POST_LOGOUT_REDIRECT_URIS]))
        .collect::<Vec<_>>()
        .join(attribute::LIST_SEPARATOR)
}
