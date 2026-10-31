//! The tenant documents a server is seeded with (`kc-server import --file`).

use serde_json::{Value, json};

use crate::mix::{Mix, tenant, user};
use crate::vocabulary::{
    ADMIN, ADMIN_API_SCOPE, ADMIN_SECRET, APP, PASSWORD, REALM, REDIRECT_URI, RESOURCE, SERVICE,
    SERVICE_SECRET,
};

/// The document of the tenant `index` of `mix`: its realm with the bench clients and users.
pub fn tenant_document(mix: Mix, index: usize) -> Value {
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
                    "oidc": {"grantTypes": [
                        "client_credentials",
                        "urn:ietf:params:oauth:grant-type:uma-ticket",
                    ]},
                    "authorization": {
                        "enforcement": "permissive",
                        "resources": [{"name": RESOURCE, "scopes": ["view"]}],
                        "scopes": [{"name": "view"}],
                    },
                },
                {
                    "clientId": APP,
                    "oidc": {
                        "grantTypes": ["authorization_code", "refresh_token"],
                        "redirectUris": [REDIRECT_URI],
                        "headlessLogin": true,
                    },
                },
                {
                    "clientId": ADMIN,
                    "authentication": {"method": "client_secret", "secret": ADMIN_SECRET},
                    "oidc": {"grantTypes": ["client_credentials"]},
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
