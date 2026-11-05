use kc_model::GrantType;
use serde_json::{Value, json};

use super::KcClient;
use crate::json::{member, strings, translated, with_members};
use crate::vocabulary::{attribute, client};

/// `grants` with `kinds` added when `enabled` says so, removed when it says not.
fn toggled(grants: Vec<String>, kinds: &[GrantType], enabled: Option<bool>) -> Vec<String> {
    let names: Vec<&str> = kinds.iter().map(|kind| kind.as_str()).collect();
    let kept = grants
        .into_iter()
        .filter(|grant| enabled.is_none() || !names.contains(&grant.as_str()));
    let added = names
        .iter()
        .filter(|_| enabled == Some(true))
        .map(|name| (*name).to_owned());
    kept.chain(added).collect()
}

/// The aliases of a `LIST_SEPARATOR`-separated list, as a JSON array.
fn aliases(listed: &str) -> Value {
    json!(
        listed
            .split(attribute::LIST_SEPARATOR)
            .filter(|alias| !alias.is_empty())
            .collect::<Vec<_>>()
    )
}

/// The native post-logout mode and URIs of Keycloak's `post.logout.redirect.uris`.
fn post_logout_members(listed: &str) -> (Value, Value) {
    let entries: Vec<&str> = listed
        .split(attribute::LIST_SEPARATOR)
        .filter(|entry| !entry.is_empty())
        .collect();
    let mode = if entries.contains(&attribute::SAME_AS_REDIRECT_URIS) {
        client::ALSO_REDIRECT_URIS
    } else {
        client::LISTED
    };
    let uris: Vec<&str> = entries
        .into_iter()
        .filter(|entry| *entry != attribute::SAME_AS_REDIRECT_URIS)
        .collect();
    (Value::from(mode), json!(uris))
}

impl KcClient {
    /// The native OIDC settings `oidc` with the members this representation names.
    pub(super) fn oidc_onto(&self, oidc: Value) -> Value {
        let grants = self.grants_onto(strings(member(&oidc, client::GRANT_TYPES)));
        let lifespan = self
            .attribute(attribute::ACCESS_TOKEN_LIFESPAN)
            .and_then(|seconds| seconds.parse::<u64>().ok())
            .map(Value::from);
        let post_logout = self
            .attribute(attribute::POST_LOGOUT_REDIRECT_URIS)
            .map(post_logout_members);
        let exchanged_refresh_tokens = self
            .attribute(attribute::EXCHANGED_REFRESH_TOKENS)
            .and_then(|keycloak| translated(&attribute::EXCHANGED_REFRESH_TOKEN_MODES, keycloak))
            .map(Value::from);
        let impersonation = self
            .attribute(attribute::IMPERSONATION_EXCHANGE)
            .map(|value| match value {
                attribute::TRUE => client::IMPERSONATION_ENABLED,
                _ => client::IMPERSONATION_DISABLED,
            })
            .map(Value::from);
        let require_dpop = self
            .attribute(attribute::DPOP_BOUND_ACCESS_TOKENS)
            .map(|value| Value::Bool(value == attribute::TRUE));
        let require_certificate_binding = self
            .attribute(attribute::CERTIFICATE_BOUND_ACCESS_TOKENS)
            .map(|value| Value::Bool(value == attribute::TRUE));
        let request_objects = self.request_objects_onto(member(&oidc, client::REQUEST_OBJECTS));
        let ciba = self.ciba_onto(member(&oidc, client::CIBA));
        let response_algorithm = self
            .attribute(attribute::AUTHORIZATION_SIGNED_RESPONSE_ALG)
            .map(Value::from);
        let assertion_providers = self
            .attribute(attribute::JWT_AUTHORIZATION_GRANT_PROVIDERS)
            .map(aliases);
        let stored_token_providers = match self.attribute(attribute::EXTERNAL_TOKEN) {
            Some(attribute::FALSE) => Some(json!([])),
            _ => self
                .attribute(attribute::EXTERNAL_TOKEN_PROVIDERS)
                .map(aliases),
        };
        let encryption = self.encryption_onto(member(&oidc, client::ENCRYPTION));
        with_members(
            oidc,
            [
                (client::GRANT_TYPES, Some(json!(grants))),
                (client::ASSERTION_PROVIDERS, assertion_providers),
                (client::STORED_TOKEN_PROVIDERS, stored_token_providers),
                (client::ENCRYPTION, encryption),
                (client::EXCHANGED_REFRESH_TOKENS, exchanged_refresh_tokens),
                (client::IMPERSONATION, impersonation),
                (client::REQUIRE_DPOP, require_dpop),
                (
                    client::REQUIRE_CERTIFICATE_BINDING,
                    require_certificate_binding,
                ),
                (client::REQUEST_OBJECTS, request_objects),
                (client::CIBA, ciba),
                (client::AUTHORIZATION_RESPONSE_ALGORITHM, response_algorithm),
                (
                    client::REDIRECT_URIS,
                    self.redirect_uris.clone().map(Value::from),
                ),
                (
                    client::WEB_ORIGINS,
                    self.web_origins.clone().map(Value::from),
                ),
                (client::ACCESS_TOKEN_LIFESPAN, lifespan),
                (
                    client::POST_LOGOUT_REDIRECTS,
                    post_logout.as_ref().map(|(mode, _)| mode.clone()),
                ),
                (
                    client::POST_LOGOUT_REDIRECT_URIS,
                    post_logout.map(|(_, uris)| uris),
                ),
            ],
        )
    }

    /// The native request object settings `current` with what this representation's attributes
    /// say, when they say anything; `any` and `none` leave the algorithm open.
    fn request_objects_onto(&self, current: &Value) -> Option<Value> {
        let required = self
            .attribute(attribute::REQUEST_OBJECT_REQUIRED)
            .map(|value| Value::Bool(value != attribute::NOT_REQUIRED));
        let algorithm = self
            .attribute(attribute::REQUEST_OBJECT_SIGNATURE_ALG)
            .map(|value| match value {
                attribute::ANY_ALGORITHM | attribute::NO_ALGORITHM => Value::Null,
                named => Value::from(named),
            });
        let encryption = self.request_object_encryption_onto(member(current, client::ENCRYPTION));
        (required.is_some() || algorithm.is_some() || encryption.is_some()).then(|| {
            with_members(
                current.clone(),
                [
                    (client::REQUIRED, required),
                    (client::SIGNING_ALGORITHM, algorithm),
                    (client::ENCRYPTION, encryption),
                ],
            )
        })
    }

    /// The native CIBA settings `current` with what this representation's attributes say, when
    /// they say anything; an empty value clears the setting.
    fn ciba_onto(&self, current: &Value) -> Option<Value> {
        let setting = |name| {
            self.attribute(name).map(|value| {
                Some(value)
                    .filter(|value| !value.is_empty())
                    .map_or(Value::Null, Value::from)
            })
        };
        let mode = setting(attribute::CIBA_DELIVERY_MODE);
        let endpoint = setting(attribute::CIBA_NOTIFICATION_ENDPOINT);
        (mode.is_some() || endpoint.is_some()).then(|| {
            with_members(
                current.clone(),
                [
                    (client::DELIVERY_MODE, mode),
                    (client::NOTIFICATION_ENDPOINT, endpoint),
                ],
            )
        })
    }

    /// `grants` with the grant types this representation turns on or off.
    fn grants_onto(&self, grants: Vec<String>) -> Vec<String> {
        let flag = |name: &str| self.attribute(name).map(|value| value == attribute::TRUE);
        [
            (
                &[GrantType::AuthorizationCode, GrantType::RefreshToken][..],
                self.standard_flow_enabled,
            ),
            (
                &[GrantType::ClientCredentials][..],
                self.service_accounts_enabled,
            ),
            (&[GrantType::DeviceCode][..], flag(attribute::DEVICE_GRANT)),
            (
                &[GrantType::TokenExchange][..],
                flag(attribute::TOKEN_EXCHANGE),
            ),
            (&[GrantType::Ciba][..], flag(attribute::CIBA_GRANT)),
            (
                &[GrantType::JwtBearer][..],
                flag(attribute::JWT_AUTHORIZATION_GRANT),
            ),
        ]
        .into_iter()
        .fold(grants, |grants, (kinds, enabled)| {
            toggled(grants, kinds, enabled)
        })
    }
}
