use std::sync::Arc;
use std::time::Duration;

use kc_model::{OidcEndpoints, OidcProviderConfig, ProviderEndpoints};
use moka::sync::Cache;
use serde::Deserialize;
use url::Url;

use crate::error::{BrokerError, BrokerResult};
use crate::http::{HttpClient, HttpRequest};
use crate::vocabulary::{discovery, path};

/// Where a provider's endpoints are and what its authorization responses carry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Endpoints {
    pub(super) authorization: Url,
    pub(super) token: Url,
    pub(super) jwks: Url,
    pub(super) userinfo: Option<Url>,
    /// Where browsers log out (OpenID Connect RP-Initiated Logout 1.0).
    pub(super) end_session: Option<Url>,
    /// Authorization responses carry `iss` (RFC 9207).
    pub(super) issuer_parameter: bool,
}

impl From<&OidcEndpoints> for Endpoints {
    fn from(endpoints: &OidcEndpoints) -> Self {
        Self {
            authorization: endpoints.authorization.clone(),
            token: endpoints.token.clone(),
            jwks: endpoints.jwks.clone(),
            userinfo: endpoints.userinfo.clone(),
            end_session: endpoints.end_session.clone(),
            issuer_parameter: false,
        }
    }
}

/// The members of a discovery document (OpenID Connect Discovery 1.0 section 3) the broker
/// uses.
#[derive(Deserialize)]
struct ProviderMetadata {
    issuer: String,
    authorization_endpoint: Url,
    token_endpoint: Url,
    jwks_uri: Url,
    #[serde(default)]
    userinfo_endpoint: Option<Url>,
    #[serde(default)]
    end_session_endpoint: Option<Url>,
    #[serde(default)]
    authorization_response_iss_parameter_supported: bool,
}

/// Discovery documents by issuer, refetched after a while.
#[derive(Clone)]
pub(super) struct Discovered(Cache<String, Arc<Endpoints>>);

impl Default for Discovered {
    fn default() -> Self {
        Self(
            Cache::builder()
                .max_capacity(discovery::CACHE_ENTRIES)
                .time_to_live(Duration::from_secs(discovery::CACHE_TTL_SECS))
                .build(),
        )
    }
}

impl Discovered {
    /// The configured endpoints, or the provider's discovery document.
    pub(super) async fn endpoints(
        &self,
        http: &dyn HttpClient,
        config: &OidcProviderConfig,
    ) -> BrokerResult<Arc<Endpoints>> {
        match &config.endpoints {
            ProviderEndpoints::Configured(endpoints) => {
                Ok(Arc::new(Endpoints::from(endpoints.as_ref())))
            }
            ProviderEndpoints::Discovered => {
                if let Some(endpoints) = self.0.get(&config.issuer) {
                    return Ok(endpoints);
                }
                let endpoints = Arc::new(discover(http, &config.issuer).await?);
                self.0.insert(config.issuer.clone(), endpoints.clone());
                Ok(endpoints)
            }
        }
    }
}

/// The document must name the issuer it was fetched for (section 4.3).
async fn discover(http: &dyn HttpClient, issuer: &str) -> BrokerResult<Endpoints> {
    let url = Url::parse(
        &[
            issuer.trim_end_matches(path::SEPARATOR),
            discovery::WELL_KNOWN,
        ]
        .concat(),
    )
    .map_err(|err| BrokerError::misconfigured(format!("invalid issuer {issuer}: {err}")))?;
    let response = http
        .send(HttpRequest::Get {
            url,
            authorization: None,
        })
        .await?;
    if !response.is_success() {
        return Err(BrokerError::unavailable(format!(
            "discovery answered {}",
            response.status
        )));
    }
    let metadata: ProviderMetadata = serde_json::from_slice(&response.body).map_err(|err| {
        BrokerError::invalid_response(format!("invalid discovery document: {err}"))
    })?;
    if metadata.issuer != issuer {
        return Err(BrokerError::invalid_response(format!(
            "the discovery document names the issuer {}",
            metadata.issuer
        )));
    }
    Ok(Endpoints {
        authorization: metadata.authorization_endpoint,
        token: metadata.token_endpoint,
        jwks: metadata.jwks_uri,
        userinfo: metadata.userinfo_endpoint,
        end_session: metadata.end_session_endpoint,
        issuer_parameter: metadata.authorization_response_iss_parameter_supported,
    })
}
