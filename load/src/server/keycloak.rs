//! Keycloak: one realm per seeded tenant, named after it, imported with `--import-realm`; users
//! sign in through the login form of the browser flow.

use async_trait::async_trait;
use goose::prelude::*;
use reqwest::header::{COOKIE, HeaderMap, LOCATION, SET_COOKIE};
use serde_json::{Value, json};
use url::Url;
use url::form_urlencoded::Serializer;

use super::{Server, authorization_request};
use crate::http::{Session, answered, failed, send, send_expecting};
use crate::mix::{Mix, tenant, user};
use crate::vocabulary::keycloak::{
    AMPERSAND, ATTRIBUTE_SEPARATOR, COOKIE_SEPARATOR, CREDENTIAL_ID, ESCAPED_AMPERSAND,
    FORM_ACTION, LOGIN_FORM, PASSWORD_FIELD, QUERY, QUOTE, REALM_FILE, REDIRECTED, USERNAME_FIELD,
    WILDCARD,
};
use crate::vocabulary::{
    ADMIN, ADMIN_SECRET, APP, PASSWORD, REDIRECT_URI, RESOURCE, SERVICE, SERVICE_SECRET, VIEW,
    param, path, request,
};

#[derive(Debug, Clone, Copy, Default)]
pub struct Keycloak;

#[async_trait]
impl Server for Keycloak {
    /// A realm representation for `kc.sh start --import-realm`: the bench clients, their service
    /// accounts and the users.
    fn seed(&self, mix: Mix, index: usize) -> Value {
        let users = (0..mix.users).map(|number| {
            json!({
                "username": user(number),
                "enabled": true,
                "email": format!("{}@{}.example", user(number), tenant(index)),
                "emailVerified": true,
                "firstName": "Bench",
                "lastName": user(number),
                "credentials": [{"type": "password", "value": PASSWORD, "temporary": false}],
            })
        });
        let service_accounts = [
            json!({
                "username": format!("service-account-{SERVICE}"),
                "enabled": true,
                "serviceAccountClientId": SERVICE,
            }),
            json!({
                "username": format!("service-account-{ADMIN}"),
                "enabled": true,
                "serviceAccountClientId": ADMIN,
                "clientRoles": {"realm-management": ["view-users", "query-users"]},
            }),
        ];
        json!({
            "realm": tenant(index),
            "enabled": true,
            "sslRequired": "none",
            "clients": [
                {
                    "clientId": SERVICE,
                    "publicClient": false,
                    "secret": SERVICE_SECRET,
                    "standardFlowEnabled": false,
                    "serviceAccountsEnabled": true,
                    "authorizationServicesEnabled": true,
                    "authorizationSettings": {
                        "policyEnforcementMode": "PERMISSIVE",
                        "decisionStrategy": "UNANIMOUS",
                        "scopes": [{"name": VIEW}],
                        "resources": [{"name": RESOURCE, "scopes": [{"name": VIEW}]}],
                        "policies": [],
                    },
                },
                {
                    "clientId": APP,
                    "publicClient": true,
                    "standardFlowEnabled": true,
                    "redirectUris": [REDIRECT_URI],
                    "attributes": {"pkce.code.challenge.method": param::S256},
                },
                {
                    "clientId": ADMIN,
                    "publicClient": false,
                    "secret": ADMIN_SECRET,
                    "standardFlowEnabled": false,
                    "serviceAccountsEnabled": true,
                },
            ],
            "users": service_accounts.into_iter().chain(users).collect::<Vec<_>>(),
        })
    }

    /// Keycloak's directory import reads the files named after their realm with this suffix.
    fn seed_file(&self, tenant: &str) -> String {
        format!("{tenant}{REALM_FILE}")
    }

    fn realm_path(&self, tenant: &str, below: &str) -> String {
        format!("/realms/{tenant}{below}")
    }

    /// An infix search, as keycloak-rs searches: Keycloak's plain search matches prefixes.
    fn user_search(&self, tenant: &str, search: &str) -> String {
        format!("/admin/realms/{tenant}/users?search={WILDCARD}{search}{WILDCARD}")
    }

    async fn authorization_code(
        &self,
        user: &mut GooseUser,
        session: &Session,
        challenge: &str,
    ) -> Result<String, Box<TransactionError>> {
        let query = Serializer::new(String::new())
            .extend_pairs(authorization_request(challenge))
            .finish();
        let page_at = format!(
            "{}{QUERY}{query}",
            self.realm_path(&session.tenant, path::AUTHORIZATION)
        );
        let page = answered(
            send(
                user,
                request::LOGIN_START,
                &page_at,
                GooseMethod::Get,
                |builder| builder,
            )
            .await?,
        )?;
        let cookies = cookies(page.headers());
        let html = page
            .text()
            .await
            .map_err(|error| failed(error.to_string()))?;
        let action = form_action(&html).ok_or_else(|| failed("no login form"))?;
        let form = [
            (USERNAME_FIELD, session.user.as_str()),
            (PASSWORD_FIELD, PASSWORD),
            (CREDENTIAL_ID, ""),
        ];
        let signed_in = answered(
            send_expecting(
                user,
                request::LOGIN_CREDENTIALS,
                &action,
                GooseMethod::Post,
                REDIRECTED,
                |builder| builder.header(COOKIE, cookies).form(&form),
            )
            .await?,
        )?;
        signed_in
            .headers()
            .get(LOCATION)
            .and_then(|location| location.to_str().ok())
            .and_then(|location| Url::parse(location).ok())
            .and_then(|location| {
                location
                    .query_pairs()
                    .find(|(name, _)| name == param::CODE)
                    .map(|(_, code)| code.into_owned())
            })
            .ok_or_else(|| failed("no code in the redirect"))
    }
}

/// The cookies `headers` set, as a `Cookie` header sends them back.
fn cookies(headers: &HeaderMap) -> String {
    headers
        .get_all(SET_COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .filter_map(|value| value.split(ATTRIBUTE_SEPARATOR).next())
        .collect::<Vec<_>>()
        .join(COOKIE_SEPARATOR)
}

/// Where the login form of `html` posts to.
fn form_action(html: &str) -> Option<String> {
    let (_, form) = html.split_once(LOGIN_FORM)?;
    let (_, from_action) = form.split_once(FORM_ACTION)?;
    let (action, _) = from_action.split_once(QUOTE)?;
    Some(action.replace(ESCAPED_AMPERSAND, AMPERSAND))
}

#[cfg(test)]
mod tests {
    use reqwest::header::HeaderValue;

    use super::*;

    #[test]
    fn the_login_form_posts_to_its_unescaped_action() {
        let html = r#"<form id="kc-form-login" onsubmit="login.disabled = true; return true;"
            action="http://localhost/realms/a/login-actions/authenticate?session_code=x&amp;tab_id=y"
            method="post">"#;
        assert_eq!(
            form_action(html).as_deref(),
            Some("http://localhost/realms/a/login-actions/authenticate?session_code=x&tab_id=y")
        );
        assert_eq!(form_action("<form id=\"other\" action=\"/x\">"), None);
    }

    #[test]
    fn set_cookies_come_back_as_one_cookie_header() {
        let mut headers = HeaderMap::new();
        headers.append(
            SET_COOKIE,
            HeaderValue::from_static("AUTH_SESSION_ID=a.b; Version=1; Path=/realms/x/; HttpOnly"),
        );
        headers.append(SET_COOKIE, HeaderValue::from_static("KC_RESTART=c; Path=/"));
        assert_eq!(cookies(&headers), "AUTH_SESSION_ID=a.b; KC_RESTART=c");
    }
}
