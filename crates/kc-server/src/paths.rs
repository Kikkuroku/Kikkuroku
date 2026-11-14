//! Route paths and URL pieces.

pub(crate) const HEALTH: &str = "/health";
pub(crate) const HEALTH_LIVE: &str = "/health/live";
pub(crate) const HEALTH_STARTED: &str = "/health/started";
pub(crate) const HEALTH_READY: &str = "/health/ready";
pub(crate) const METRICS: &str = "/metrics";

/// Path parameters.
pub(crate) mod param {
    pub(crate) const TENANT: &str = "tenant";
    pub(crate) const REALM: &str = "realm";
    pub(crate) const ALIAS: &str = "alias";
    pub(crate) const SESSION: &str = "session";
    pub(crate) const STEP: &str = "step";
    /// A client by its `client_id`.
    pub(crate) const CLIENT: &str = "client";
    /// A resource of a resource server by its id.
    pub(crate) const RESOURCE: &str = "resource";
}

/// The admin API's OpenAPI document, its Swagger UI and the JSON Schema of realm documents,
/// outside every tenant.
pub(crate) const OPENAPI: &str = "/admin/v1/openapi.json";
pub(crate) const SWAGGER_UI: &str = "/admin/v1/swagger-ui";
pub(crate) const SWAGGER_UI_INIT: &str = "/admin/v1/swagger-ui.js";
pub(crate) const DOCUMENT_SCHEMA: &str = "/admin/v1/realm-document.schema.json";
pub(crate) const ACCOUNT_OPENAPI: &str = "/account/v1/openapi.json";

/// Prefix of tenant routes in path resolution mode.
pub(crate) const TENANT_SCOPE: &str = "/t/{tenant}";
pub(crate) const TENANT_SEGMENT: &str = "t";
/// The tenant as a variable of URL templates.
pub(crate) const TENANT_VARIABLE: &str = "{tenant}";
pub(crate) const REALM_SCOPE: &str = "/realms/{realm}";
pub(crate) const REALMS_SEGMENT: &str = "realms";
/// An identity provider alias, below [`kc_broker::vocabulary::path::BROKER`].
pub(crate) const ALIAS_SEGMENT: &str = "/{alias}";

/// Relative to a realm.
pub(crate) const DISCOVERY: &str = "/.well-known/openid-configuration";
pub(crate) const OIDC: &str = "/protocol/openid-connect";

/// Relative to [`OIDC`].
pub(crate) mod oidc {
    pub(crate) const CERTS: &str = "/certs";
    pub(crate) const TOKEN: &str = "/token";
    pub(crate) const IMPERSONATE: &str = "/impersonate";
    pub(crate) const INTROSPECT: &str = "/token/introspect";
    pub(crate) const REVOKE: &str = "/revoke";
    pub(crate) const USERINFO: &str = "/userinfo";
    pub(crate) const AUTH: &str = "/auth";
    pub(crate) const PUSHED_REQUEST: &str = "/ext/par/request";
    pub(crate) const DEVICE_AUTHORIZATION: &str = "/auth/device";
    /// CIBA: where clients ask for a user's approval, and where the authentication device
    /// reports it.
    pub(crate) const BACKCHANNEL_AUTHENTICATION: &str = "/ext/ciba/auth";
    pub(crate) const BACKCHANNEL_CALLBACK: &str = "/ext/ciba/auth/callback";
    pub(crate) const HEADLESS_START: &str = "/headless/start";
    pub(crate) const HEADLESS_CONTINUE: &str = "/headless/continue";
    pub(crate) const LOGOUT: &str = "/logout";
}

/// Marks a SAML response the browser posts to the broker endpoint again from the realm's own
/// page, a post that carries the browser's `SameSite=Lax` cookies.
pub(crate) const REPOSTED: &str = "kc_reposted";
pub(crate) const REPOSTED_VALUE: &str = "true";

/// Relative to a realm: where service providers send SAML requests and responses.
pub(crate) const SAML: &str = "/protocol/saml";

/// Relative to [`SAML`].
pub(crate) mod saml {
    /// The realm's identity provider metadata; after a broker endpoint, its service provider
    /// metadata for the provider.
    pub(crate) const DESCRIPTOR: &str = "/descriptor";
    /// Below it, by [`super::CLIENT_SEGMENT`], the IdP-initiated logins of providers.
    pub(crate) const CLIENTS: &str = "/clients";
}

/// Relative to a realm: dynamic client registration (RFC 7591, RFC 7592).
pub(crate) const CLIENT_REGISTRATIONS: &str = "/clients-registrations/openid-connect";
/// Relative to [`CLIENT_REGISTRATIONS`]: one registered client.
pub(crate) const CLIENT_SEGMENT: &str = "/{client}";
/// Between the segments of a path.
pub(crate) const SEPARATOR: &str = "/";

/// Relative to a realm: resource servers register their resources (UMA 2.0 Federated
/// Authorization section 3.2).
pub(crate) const RESOURCE_SET: &str = "/authz/protection/resource_set";
/// Relative to [`RESOURCE_SET`]: one resource.
pub(crate) const RESOURCE_SEGMENT: &str = "/{resource}";

/// Relative to a realm: below it, the routes of extensions.
pub(crate) const EXTENSIONS: &str = "/ext";

/// Relative to a realm: where users enter the code a device shows.
pub(crate) const DEVICE: &str = "/device";

/// Relative to a realm: answers to login pages.
pub(crate) const LOGIN_ACTIONS: &str = "/login-actions";

/// Relative to a realm: the files login pages load.
pub(crate) const RESOURCES: &str = "/resources";

/// Relative to [`RESOURCES`].
pub(crate) mod resources {
    /// The first characters of the hex SHA-256 digest of the file's content.
    pub(crate) const DIGEST_SEGMENT: &str = "/{digest}";
    /// Below [`RESOURCES`]: the files of pages showing an organization's theme.
    pub(crate) const ORGANIZATIONS: &str = "/organizations";
    pub(crate) const ORGANIZATION_SEGMENT: &str = "/{organization}";
    pub(crate) const NAME_SEGMENT: &str = "/{name}";
}

/// Relative to [`LOGIN_ACTIONS`].
pub(crate) mod login_actions {
    /// Confirms an RP-initiated logout.
    pub(crate) const LOGOUT: &str = "/logout";
    /// An authentication session: its current page.
    pub(crate) const SESSION_SEGMENT: &str = "/{session}";
    /// Relative to [`SESSION_SEGMENT`]: answers to the session's page `{step}`.
    pub(crate) const STEP_SEGMENT: &str = "/{step}";
    /// Relative to [`SESSION_SEGMENT`]: the flows a session switches to.
    pub(crate) const AUTHENTICATE: &str = "/authenticate";
    pub(crate) const REGISTRATION: &str = "/registration";
    pub(crate) const RESET_CREDENTIALS: &str = "/reset-credentials";
    /// Query parameter naming the authentication session of a provider's login button.
    pub(crate) const SESSION: &str = "session";
}

/// Fetch metadata the browser attaches to requests.
pub(crate) mod fetch_metadata {
    pub(crate) const SITE: &str = "sec-fetch-site";
    /// What the answer is for: `document` for a navigation.
    pub(crate) const DEST: &str = "sec-fetch-dest";
    pub(crate) const DOCUMENT: &str = "document";
    pub(crate) const SAME_ORIGIN: &str = "same-origin";
    /// The `Origin` of requests whose referrer policy hides it.
    pub(crate) const OPAQUE_ORIGIN: &str = "null";
}

pub(crate) mod separator {
    pub(crate) const PATH: &str = "/";
    pub(crate) const PORT: char = ':';
    pub(crate) const HOST_LABEL: char = '.';
    pub(crate) const SCHEME: &str = "://";
}

/// A realm-relative route: `/realms/{realm}` followed by `parts`.
pub(crate) fn realm_route(parts: &[&str]) -> String {
    [REALM_SCOPE].iter().chain(parts).copied().collect()
}

/// A route of an authentication session: its login actions followed by `parts`.
pub(crate) fn session_route(parts: &[&str]) -> String {
    realm_route(
        &[LOGIN_ACTIONS, login_actions::SESSION_SEGMENT]
            .into_iter()
            .chain(parts.iter().copied())
            .collect::<Vec<_>>(),
    )
}
