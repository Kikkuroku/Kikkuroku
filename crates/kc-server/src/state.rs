use std::fmt;
use std::sync::Arc;

use kc_authn::{FlowEngine, RequiredActions, builtin};
use kc_broker::{Broker, Connectors, OAuth2Connector, OidcConnector, with_first_login_steps};
use kc_email::{EmailRenderer, EmailTemplates, SenderSource, SmtpSenders};
use kc_login::LoginService;
use kc_model::{Realm, Tenant, TenantAddress};
use kc_oidc::client_auth::{JwksResolver, NoRemoteJwks};
use kc_oidc::grant::TokenEndpoint;
use kc_oidc::logout::{BackchannelNotifier, NoBackchannel};
use kc_oidc::{KeySource, MapperRegistry};
use kc_storage::Store;
use kc_theme::{PageRenderer, Theme};

use crate::backchannel::HttpBackchannelNotifier;
use crate::config::{BrokeringConfig, ServerConfig};
use crate::error::ApiError;
use crate::jwks::HttpJwks;
use crate::keys::CachedKeys;
use crate::provider_http::ProviderHttp;

/// Realms whose parsed keys are kept in memory.
const KEY_RING_CAPACITY: u64 = 10_000;

#[derive(Clone)]
pub struct AppState {
    store: Arc<dyn Store>,
    config: Arc<ServerConfig>,
    oidc: Arc<OidcServices>,
}

/// The pluggable parts of the OpenID Connect endpoints.
#[derive(Clone)]
pub struct OidcServices {
    pub tokens: TokenEndpoint,
    pub mappers: MapperRegistry,
    pub keys: Arc<dyn KeySource>,
    pub jwks: Arc<dyn JwksResolver>,
    pub login: LoginService,
    pub theme: Arc<dyn PageRenderer>,
    pub backchannel: Arc<dyn BackchannelNotifier>,
    /// Renders the e-mails logins send.
    pub emails: Arc<dyn EmailRenderer>,
    /// Sends them through each realm's mail settings.
    pub senders: Arc<dyn SenderSource>,
}

impl Default for OidcServices {
    fn default() -> Self {
        Self {
            tokens: TokenEndpoint::standard(),
            mappers: MapperRegistry::default(),
            keys: Arc::new(CachedKeys::new(KEY_RING_CAPACITY)),
            jwks: Arc::new(NoRemoteJwks),
            login: LoginService::new(
                FlowEngine::new(with_first_login_steps(builtin::built_in())),
                RequiredActions::built_in(),
            ),
            theme: Arc::new(Theme::built_in().expect("the built-in theme is valid")),
            backchannel: Arc::new(NoBackchannel),
            emails: Arc::new(
                EmailTemplates::built_in().expect("the built-in e-mail templates are valid"),
            ),
            senders: Arc::new(SmtpSenders::default()),
        }
    }
}

impl OidcServices {
    /// The defaults, with remote client JWK Sets fetched, logout tokens sent and identity
    /// providers reached over HTTP when configured.
    pub fn for_config(config: &ServerConfig) -> reqwest::Result<Self> {
        let jwks = config.client_jwks.clone().map(HttpJwks::new).transpose()?;
        let backchannel = config
            .backchannel_logout
            .clone()
            .map(HttpBackchannelNotifier::new)
            .transpose()?;
        let broker = config.brokering.as_ref().map(broker).transpose()?;
        let defaults = Self::default();
        Ok(Self {
            jwks: jwks.map_or(defaults.jwks.clone(), |remote| Arc::new(remote)),
            backchannel: backchannel.map_or(defaults.backchannel.clone(), |http| Arc::new(http)),
            login: broker.map_or(defaults.login.clone(), |broker| {
                defaults.login.clone().with_broker(broker)
            }),
            ..defaults
        })
    }
}

/// Identity providers over HTTP, their keys cached like clients' keys.
fn broker(config: &BrokeringConfig) -> reqwest::Result<Broker> {
    let http = Arc::new(ProviderHttp::new(config.clone())?);
    let oidc = OidcConnector::new(http.clone(), Arc::new(HttpJwks::new(config.jwks())?));
    let connectors =
        Connectors::new(Arc::new(oidc)).with_oauth2(Arc::new(OAuth2Connector::new(http)));
    Ok(Broker::new(connectors))
}

impl AppState {
    pub fn new(store: Arc<dyn Store>, config: ServerConfig) -> Self {
        Self {
            store,
            config: Arc::new(config),
            oidc: Arc::new(OidcServices::default()),
        }
    }

    #[must_use]
    pub fn with_oidc(self, oidc: OidcServices) -> Self {
        Self {
            oidc: Arc::new(oidc),
            ..self
        }
    }

    pub fn store(&self) -> &dyn Store {
        self.store.as_ref()
    }

    pub(crate) fn shared_store(&self) -> Arc<dyn Store> {
        Arc::clone(&self.store)
    }

    pub fn config(&self) -> &ServerConfig {
        &self.config
    }

    pub fn oidc(&self) -> &OidcServices {
        &self.oidc
    }

    /// The issuer identifier of `realm`.
    pub fn issuer(&self, tenant: &Tenant, realm: &Realm) -> String {
        self.config
            .tenancy
            .resolution
            .issuer(&self.config.http.public_url, tenant, &realm.name)
    }

    /// The enabled tenant `address` names.
    pub(crate) async fn tenant(&self, address: &TenantAddress) -> Result<Tenant, ApiError> {
        let sys = self.store.begin_system().await?;
        let tenant = match address {
            TenantAddress::Name(name) => sys.tenants().get_by_name(name).await?,
            TenantAddress::Domain(domain) => sys.tenants().get_by_domain(domain).await?,
        };
        sys.rollback().await?;
        tenant
            .filter(|tenant| tenant.enabled)
            .ok_or_else(ApiError::not_found)
    }
}

impl fmt::Debug for AppState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AppState")
            .field("store", &self.store)
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for OidcServices {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OidcServices")
            .field("tokens", &self.tokens)
            .field("mappers", &self.mappers)
            .finish_non_exhaustive()
    }
}
