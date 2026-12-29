use std::collections::BTreeMap;
use std::fmt;
use std::net::{IpAddr, SocketAddr};

use axum::extract::{ConnectInfo, FromRequestParts, Path};
use axum::http::HeaderMap;
use axum::http::header::{HOST, USER_AGENT};
use axum::http::request::Parts;
use kc_crypto::x509::CertificateChain;
use kc_login::Navigation;
use kc_model::{ClientAddress, Realm, RealmName, ResolvedTenant, Tenant, Timestamp, UserAgent};
use kc_oidc::Issuer;
use kc_oidc::endpoint::{ActiveToken, EndpointContext, active_access_token};
use kc_storage::{StorageResult, TenantTransaction};

use crate::error::ApiError;
use crate::paths::{fetch_metadata, param};
use crate::routes::oidc::bearer;
use crate::state::AppState;
use crate::telemetry;
use crate::tenancy::host_domain;

/// A request addressed to an enabled realm of an enabled tenant, with a transaction bound to
/// that tenant - the per-request context (Keycloak's `KeycloakSession`).
pub struct RealmRequest {
    pub(crate) tenant: Tenant,
    pub(crate) realm: Realm,
    pub(crate) tx: Box<dyn TenantTransaction>,
    /// The address the request came from.
    pub(crate) ip_address: Option<IpAddr>,
    pub(crate) user_agent: Option<UserAgent>,
    /// The TLS client certificate chain a trusted proxy passed on.
    pub(crate) client_certificate: Option<CertificateChain>,
    pub(crate) navigation: Navigation,
    /// Whether the path named the tenant on a host that is none of its own domains, where
    /// other tenants are served too.
    pub(crate) shared_host: bool,
}

impl FromRequestParts<AppState> for RealmRequest {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let Path(params) = Path::<BTreeMap<String, String>>::from_request_parts(parts, state)
            .await
            .map_err(|_| ApiError::not_found())?;
        let host = parts.headers.get(HOST).and_then(|host| host.to_str().ok());
        let domain = host.and_then(host_domain);
        let by_path = params.contains_key(param::TENANT);
        let address = state
            .config()
            .tenancy
            .resolution
            .address(host, params.get(param::TENANT).map(String::as_str))
            .ok_or_else(ApiError::not_found)?;
        let realm_name = params
            .get(param::REALM)
            .and_then(|realm| RealmName::parse(realm).ok())
            .ok_or_else(ApiError::not_found)?;
        let resolved = parts
            .extensions
            .get::<ResolvedTenant>()
            .and_then(|resolved| resolved.for_address(&address))
            .cloned();
        let tenant = match resolved {
            Some(tenant) => tenant,
            None => state.tenant(&address).await?,
        };
        let shared_host = by_path
            && !domain.is_some_and(|domain| tenant.domains.hosts().any(|own| *own == domain));
        let tx = state.store().begin(tenant.context()).await?;
        let realm = tx
            .realms()
            .get_by_name(&realm_name)
            .await?
            .filter(|realm| realm.enabled)
            .ok_or_else(ApiError::not_found)?;
        telemetry::record_realm(&tenant.name, &realm.name);
        let peer = ConnectInfo::<SocketAddr>::from_request_parts(parts, state)
            .await
            .ok()
            .map(|ConnectInfo(address)| address.ip());
        let ip_address = parts
            .extensions
            .get::<ClientAddress>()
            .map_or(peer, |client| client.ip());
        let user_agent = parts
            .headers
            .get(USER_AGENT)
            .and_then(|value| value.to_str().ok())
            .and_then(UserAgent::from_header);
        let client_certificate = state
            .oidc()
            .client_certificates
            .as_ref()
            .and_then(|certificates| certificates.presented(peer, &parts.headers));
        Ok(Self {
            tenant,
            realm,
            tx,
            ip_address,
            user_agent,
            client_certificate,
            navigation: navigation(&parts.headers),
            shared_host,
        })
    }
}

/// A navigation unless the fetch metadata says the browser loads the answer into a page.
fn navigation(headers: &HeaderMap) -> Navigation {
    match headers
        .get(fetch_metadata::DEST)
        .and_then(|value| value.to_str().ok())
    {
        None | Some(fetch_metadata::DOCUMENT) => Navigation::TopLevel,
        Some(_) => Navigation::Embedded,
    }
}

impl RealmRequest {
    pub fn tenant(&self) -> &Tenant {
        &self.tenant
    }

    pub fn realm(&self) -> &Realm {
        &self.realm
    }

    /// The transaction of the request; [`RealmRequest::commit`] keeps what it wrote.
    pub fn tx(&self) -> &dyn TenantTransaction {
        self.tx.as_ref()
    }

    pub async fn commit(self) -> StorageResult<()> {
        self.tx.commit().await
    }

    pub async fn rollback(self) -> StorageResult<()> {
        self.tx.rollback().await
    }
}

/// A request to a realm carrying an active access token the realm issued
/// (`Authorization: Bearer`); refused with 401 otherwise.
#[derive(Debug)]
pub struct RealmBearer {
    pub request: RealmRequest,
    /// The token, its client, its user and session.
    pub token: ActiveToken,
}

impl FromRequestParts<AppState> for RealmBearer {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let request = RealmRequest::from_request_parts(parts, state).await?;
        let token = active_token(state, &request, bearer(&parts.headers)?).await?;
        Ok(Self { request, token })
    }
}

pub(crate) async fn active_token(
    state: &AppState,
    request: &RealmRequest,
    token: &str,
) -> Result<ActiveToken, ApiError> {
    let keys = state
        .oidc()
        .keys
        .key_ring(request.tx(), request.realm.context())
        .await?;
    let issuer = state.issuer(&request.tenant, &request.realm);
    let ctx = EndpointContext {
        tx: request.tx(),
        realm: &request.realm,
        issuer: Issuer {
            url: &issuer,
            keys: &keys,
            now: Timestamp::now(),
        },
        registry: &state.oidc().mappers,
    };
    Ok(active_access_token(&ctx, token).await?)
}

impl fmt::Debug for RealmRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RealmRequest")
            .field("tenant", &self.tenant.name)
            .field("realm", &self.realm.name)
            .finish_non_exhaustive()
    }
}
