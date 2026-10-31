//! keycloak-rs: one tenant per seeded document, each with the realm `main`; users sign in
//! through the headless login API.

use async_trait::async_trait;
use goose::prelude::*;
use serde_json::{Map, Value, json};

use super::Server;
use super::authorization_request;
use crate::http::{Session, failed, json_of, send, text};
use crate::mix::{Mix, tenant, user};
use crate::vocabulary::{
    ADMIN, ADMIN_API_SCOPE, ADMIN_SECRET, APP, PASSWORD, REALM, REDIRECT_URI, RESOURCE, SERVICE,
    SERVICE_SECRET, VIEW, param, path, request,
};

const AUTHORIZED: &str = "authorized";
const SEED_FILE: &str = ".json";

#[derive(Debug, Clone, Copy, Default)]
pub struct Kikkuroku;

#[async_trait]
impl Server for Kikkuroku {
    /// A tenant document for `kc-server import --file`: the realm with the bench clients and
    /// users.
    fn seed(&self, mix: Mix, index: usize) -> Value {
        let users: Vec<Value> = (0..mix.users)
            .map(|number| {
                json!({
                    "username": user(number),
                    "email": format!("{}@{}.example", user(number), tenant(index)),
                    "emailVerified": true,
                    "firstName": "Bench",
                    "lastName": user(number),
                    "password": {"value": PASSWORD},
                })
            })
            .collect();
        json!({
            "version": 1,
            "tenant": {"name": tenant(index)},
            "realms": [{
                "version": 1,
                "realm": {"name": REALM},
                "clients": [
                    {
                        "clientId": SERVICE,
                        "authentication": {"method": "client_secret", "secret": SERVICE_SECRET},
                        "oidc": {"grantTypes": [param::CLIENT_CREDENTIALS, param::UMA_TICKET]},
                        "authorization": {
                            "enforcement": "permissive",
                            "resources": [{"name": RESOURCE, "scopes": [VIEW]}],
                            "scopes": [{"name": VIEW}],
                        },
                    },
                    {
                        "clientId": APP,
                        "oidc": {
                            "grantTypes": [param::AUTHORIZATION_CODE, param::REFRESH_TOKEN],
                            "redirectUris": [REDIRECT_URI],
                            "headlessLogin": true,
                        },
                    },
                    {
                        "clientId": ADMIN,
                        "authentication": {"method": "client_secret", "secret": ADMIN_SECRET},
                        "oidc": {"grantTypes": [param::CLIENT_CREDENTIALS]},
                        "clientScopes": {ADMIN_API_SCOPE: "default"},
                        "fullScopeAllowed": true,
                        "serviceAccountRoles": {"clients": {
                            "realm-management": ["view-users", "query-users"],
                        }},
                    },
                ],
                "users": users,
            }],
        })
    }

    fn seed_file(&self, tenant: &str) -> String {
        format!("{tenant}{SEED_FILE}")
    }

    fn realm_path(&self, tenant: &str, below: &str) -> String {
        format!("/t/{tenant}/realms/{REALM}{below}")
    }

    fn user_search(&self, tenant: &str, search: &str) -> String {
        format!("/t/{tenant}/admin/v1/realms/{REALM}/users?search={search}")
    }

    async fn authorization_code(
        &self,
        user: &mut GooseUser,
        session: &Session,
        challenge: &str,
    ) -> Result<String, Box<TransactionError>> {
        let start: Map<String, Value> = authorization_request(challenge)
            .into_iter()
            .map(|(name, value)| (name.to_owned(), Value::from(value)))
            .collect();
        let started_at = self.realm_path(&session.tenant, path::HEADLESS_START);
        let started = json_of(
            send(
                user,
                request::LOGIN_START,
                &started_at,
                GooseMethod::Post,
                |builder| builder.json(&start),
            )
            .await?,
        )
        .await?;
        let answer = json!({
            "session": started.get("session").cloned().unwrap_or(Value::Null),
            "session_token": started.get("session_token").cloned().unwrap_or(Value::Null),
            "fields": {"username": session.user, "password": PASSWORD},
        });
        let continued_at = self.realm_path(&session.tenant, path::HEADLESS_CONTINUE);
        let done = json_of(
            send(
                user,
                request::LOGIN_CREDENTIALS,
                &continued_at,
                GooseMethod::Post,
                |builder| builder.json(&answer),
            )
            .await?,
        )
        .await?;
        if done.get("status").and_then(Value::as_str) != Some(AUTHORIZED) {
            return Err(failed(format!("login ended as {done}")));
        }
        text(&done, param::CODE)
    }
}
