use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use kc_admin_api::components::RealmComponents;
use kc_admin_api::representation::{ExtensionPoint, ProviderCatalog};
use kc_authn::FlowEngine;
use kc_broker::{Broker, Connectors, IdpMappers, OAuth2Connector, OidcConnector, SamlConnector};
use kc_core::user_profile::ValidatorRegistry;
use kc_core::{BreachSource, EventListener, EventPublisher, EventSink, LoggingListener};
use kc_email::{
    EmailRenderer, EmailTemplates, SenderSource, SmtpSenders, TrustAnchors, UnavailableTemplates,
};
use kc_login::LoginService;
use kc_model::{ProviderId, Quotas, Realm, Tenant, TenantAddress, TenantLimits};
use kc_net::Destinations;
use kc_oidc::client_auth::{JwksResolver, NoRemoteJwks};
use kc_oidc::grant::ciba::{
    AuthenticationChannel, ClientNotifier, NoAuthenticationChannel, NoClientNotifier,
};
use kc_oidc::grant::{Grant, JwtBearerGrant, NoProviderKeys, ProviderKeys, TokenEndpoint};
use kc_oidc::logout::{BackchannelNotifier, NoBackchannel};
use kc_oidc::registration::HostResolver;
use kc_oidc::{KeySource, MapperRegistry};
use kc_storage::Store;

use crate::authentication_channel::HttpAuthenticationChannel;
use crate::backchannel::HttpBackchannelNotifier;
use crate::client_certificates::ClientCertificates;
use crate::components::RealmProviders;
use crate::config::{BrokeringConfig, ServerConfig};
use crate::email_events::{EMAIL_LISTENER, EmailEventListener};
use crate::error::ApiError;
use crate::extension::Extensions;
use crate::health::{ClockSkew, Draining, HealthBoard, HealthMonitor, StorageClock};
use crate::hosts::SystemHosts;
use crate::jobs::OutboxWaker;
use crate::jwks::HttpJwks;
use crate::keys::CachedKeys;
use crate::limits::RequestLimiter;
use crate::paths::{OIDC, oidc};
use crate::provider_http::ProviderHttp;
use crate::pwned_passwords::PwnedPasswords;
use crate::smtp_tokens::HttpSmtpTokens;
use crate::telemetry::EventCounter;
use crate::theme::ThemeCell;
use crate::webhook::{WEBHOOK_SINK, WebhookSink};

/// The id realms name the logging listener by.
pub const LOG_LISTENER: &str = "log";

fn built_in_id(id: &'static str) -> ProviderId {
    ProviderId::from_builtin(id)
}

/// The built-in e-mail templates, or a stand-in failing every e-mail when they could not be
/// built.
fn built_in_emails() -> Arc<dyn EmailRenderer> {
    match EmailTemplates::built_in() {
        Ok(templates) => Arc::new(templates),
        Err(err) => {
            tracing::error!(error = %err, "the built-in e-mail templates could not be built");
            Arc::new(UnavailableTemplates::new(&err))
        }
    }
}

/// Realms whose parsed keys are kept in memory.
const KEY_RING_CAPACITY: u64 = 10_000;

#[derive(Clone)]
pub struct AppState {
    store: Arc<dyn Store>,
    config: Arc<ServerConfig>,
    oidc: Arc<OidcServices>,
    extensions: Arc<Extensions>,
    realms: RealmProviders,
    outbox: OutboxWaker,
    events: EventPublisher,
    draining: Draining,
    health: HealthBoard,
    limiter: Arc<RequestLimiter>,
}

/// The pluggable parts of the OpenID Connect endpoints.
#[derive(Clone)]
pub struct OidcServices {
    pub tokens: TokenEndpoint,
    pub mappers: MapperRegistry,
    pub keys: Arc<dyn KeySource>,
    pub jwks: Arc<dyn JwksResolver>,
    pub login: LoginService,
    /// The login pages' theme, replaced while the server runs when it has a directory.
    pub theme: Arc<ThemeCell>,
    pub backchannel: Arc<dyn BackchannelNotifier>,
    /// Tells users' authentication devices about backchannel authentication requests.
    pub channel: Arc<dyn AuthenticationChannel>,
    /// Tells clients in the ping mode that their backchannel authentication requests were
    /// decided.
    pub client_notifier: Arc<dyn ClientNotifier>,
    /// Renders the e-mails logins send.
    pub emails: Arc<dyn EmailRenderer>,
    /// Sends them through each realm's mail settings.
    pub senders: Arc<dyn SenderSource>,
    /// The `webhook` event sink, when configured.
    pub webhook: Option<Arc<dyn EventSink>>,
    /// Resolves the trusted hosts of client registration policies.
    pub hosts: Arc<dyn HostResolver>,
    /// TLS client certificates from a trusted proxy; `None` takes none.
    pub client_certificates: Option<Arc<ClientCertificates>>,
}

impl Default for OidcServices {
    fn default() -> Self {
        Self {
            tokens: TokenEndpoint::standard().with_grant(jwt_bearer(Arc::new(NoProviderKeys))),
            mappers: MapperRegistry::default(),
            keys: Arc::new(CachedKeys::new(KEY_RING_CAPACITY)),
            jwks: Arc::new(NoRemoteJwks),
            login: LoginService::new(
                FlowEngine::new(Extensions::default().flow_steps()),
                Extensions::default().all_required_actions(),
            )
            .with_federations(Extensions::default().federations(&Destinations::default()))
            .with_password_verifiers(Extensions::default().password_verifiers()),
            theme: Arc::new(ThemeCell::default()),
            backchannel: Arc::new(NoBackchannel),
            channel: Arc::new(NoAuthenticationChannel),
            client_notifier: Arc::new(NoClientNotifier),
            emails: built_in_emails(),
            senders: Arc::new(SmtpSenders::default()),
            webhook: None,
            hosts: Arc::new(SystemHosts),
            client_certificates: None,
        }
    }
}

impl OidcServices {
    /// The defaults, with remote client JWK Sets fetched, logout tokens sent, identity
    /// providers and authentication devices reached and SMTP access tokens obtained over HTTP
    /// when configured.
    pub fn for_config(config: &ServerConfig) -> reqwest::Result<Self> {
        Self::extended(config, &Extensions::default())
    }

    /// [`OidcServices::for_config`] with what `extensions` add: flow steps, required actions,
    /// protocol and identity provider mappers and connectors. The state the services go into
    /// hands the login service its event listeners.
    pub fn extended(config: &ServerConfig, extensions: &Extensions) -> reqwest::Result<Self> {
        Self::trusting(config, extensions, TrustAnchors::default())
    }

    /// [`OidcServices::extended`], verifying SMTP servers against `trust` as well.
    pub fn trusting(
        config: &ServerConfig,
        extensions: &Extensions,
        trust: TrustAnchors,
    ) -> reqwest::Result<Self> {
        let destinations = config.outbound.destinations();
        let jwks = config
            .client_jwks
            .clone()
            .map(|jwks| HttpJwks::new(jwks, destinations.clone()))
            .transpose()?;
        let backchannel = config
            .backchannel_logout
            .clone()
            .map(|backchannel| HttpBackchannelNotifier::new(backchannel, destinations.clone()))
            .transpose()?;
        let channel = config
            .authentication_channel
            .clone()
            .map(HttpAuthenticationChannel::new)
            .transpose()?;
        let broker = config
            .brokering
            .as_ref()
            .map(|brokering| broker(brokering, extensions, &destinations))
            .transpose()?;
        let smtp_tokens = config
            .smtp_tokens
            .clone()
            .map(|tokens| HttpSmtpTokens::new(tokens, destinations.clone()))
            .transpose()?;
        let webhook = config
            .event_webhook
            .clone()
            .map(WebhookSink::new)
            .transpose()?;
        let breaches = config
            .breached_passwords
            .as_ref()
            .map(PwnedPasswords::new)
            .transpose()?
            .map_or_else(BreachSource::default, |source| {
                BreachSource::new(Arc::new(source))
            });
        let defaults = Self::default();
        let jwks: Arc<dyn JwksResolver> =
            jwks.map_or(defaults.jwks.clone(), |remote| Arc::new(remote));
        let login = LoginService::new(
            FlowEngine::new(extensions.flow_steps()),
            extensions.all_required_actions(),
        )
        .with_client_keys(Arc::clone(&jwks))
        .with_federations(extensions.federations(&destinations))
        .with_password_verifiers(extensions.password_verifiers())
        .with_breached_passwords(breaches);
        Ok(Self {
            tokens: broker
                .as_ref()
                .map_or(defaults.tokens.clone(), |(_, keys)| {
                    defaults.tokens.clone().with_grant(jwt_bearer(keys.clone()))
                }),
            mappers: extensions.protocol_mappers(defaults.mappers.clone()),
            jwks,
            client_notifier: backchannel
                .clone()
                .map_or(defaults.client_notifier.clone(), |http| Arc::new(http)),
            backchannel: backchannel.map_or(defaults.backchannel.clone(), |http| Arc::new(http)),
            channel: channel.map_or(defaults.channel.clone(), |http| Arc::new(http)),
            login: broker.map_or(login.clone(), |(broker, _)| login.with_broker(broker)),
            webhook: webhook.map(|webhook| Arc::new(webhook) as Arc<dyn EventSink>),
            senders: Arc::new(SmtpSenders {
                trust,
                destinations,
                ..smtp_tokens.map_or_else(SmtpSenders::default, |tokens| SmtpSenders {
                    tokens: Arc::new(tokens),
                    ..SmtpSenders::default()
                })
            }),
            ..defaults
        })
    }
}

/// Identity providers over HTTP, their keys cached like clients' keys, with the extensions'
/// connectors and mappers; and the keys of OpenID Connect providers for their assertions.
fn broker(
    config: &BrokeringConfig,
    extensions: &Extensions,
    destinations: &Destinations,
) -> reqwest::Result<(Broker, Arc<dyn ProviderKeys>)> {
    let http = Arc::new(ProviderHttp::new(config.clone(), destinations.clone())?);
    let oidc = Arc::new(OidcConnector::new(
        http.clone(),
        Arc::new(HttpJwks::new(config.jwks(), destinations.clone())?),
    ));
    let connectors = Connectors::new(oidc.clone())
        .with_oauth2(Arc::new(OAuth2Connector::new(http)))
        .with_saml(Arc::new(SamlConnector));
    let broker = Broker::new(extensions.connectors(connectors))
        .with_mappers(extensions.idp_mappers(IdpMappers::default()));
    Ok((broker, oidc))
}

/// The JWT bearer grant verifying assertions with `keys`; they may name the issuer or the token
/// endpoint as audience.
fn jwt_bearer(keys: Arc<dyn ProviderKeys>) -> Arc<dyn Grant> {
    Arc::new(JwtBearerGrant::new(keys).with_audience_path([OIDC, oidc::TOKEN].concat()))
}

impl AppState {
    pub fn new(store: Arc<dyn Store>, config: ServerConfig) -> Self {
        Self {
            store,
            config: Arc::new(config),
            oidc: Arc::new(OidcServices::default()),
            extensions: Arc::new(Extensions::default()),
            realms: RealmProviders::default(),
            outbox: OutboxWaker::default(),
            events: EventPublisher::default(),
            draining: Draining::default(),
            health: HealthBoard::default(),
            limiter: Arc::new(RequestLimiter::default()),
        }
        .wired()
    }

    /// The state with what `extensions` add that the OpenID Connect services do not hold:
    /// presets, the admin authorizer, event listeners and realm routes. Build the services
    /// with [`OidcServices::extended`] from the same extensions.
    #[must_use]
    pub fn with_extensions(self, extensions: Extensions) -> Self {
        Self {
            extensions: Arc::new(extensions),
            ..self
        }
        .wired()
    }

    /// Every event listener and sink realms may name: the built-in `email` and `log`
    /// listeners, the `webhook` sink when configured, and the extensions' listeners and sinks.
    pub(crate) fn events(&self) -> &EventPublisher {
        &self.events
    }

    /// The ids configuration may name at each extension point: the extensions' catalog, with
    /// the event listeners and sinks as the server runs them, built-in ones included.
    pub fn provider_catalog(&self) -> ProviderCatalog {
        self.extensions
            .catalog()
            .with(
                ExtensionPoint::EventListener,
                self.events.listener_ids().map(ProviderId::as_str),
            )
            .with(
                ExtensionPoint::EventSink,
                self.events.sink_ids().map(ProviderId::as_str),
            )
    }

    /// The state with its event listeners rebuilt and handed to the login service, and the
    /// providers realms install in its registries.
    fn wired(self) -> Self {
        let email = EmailEventListener::new(Arc::clone(&self.oidc.emails), self.outbox.clone());
        let counter = EventCounter::new(self.config.telemetry.clone());
        let built_in: [(&str, Arc<dyn EventListener>); 2] = [
            (EMAIL_LISTENER, Arc::new(email)),
            (LOG_LISTENER, Arc::new(LoggingListener)),
        ];
        let with_listeners = built_in.into_iter().fold(
            EventPublisher::default().with_listener_everywhere(Arc::new(counter)),
            |events, (id, listener)| events.with_listener(built_in_id(id), listener),
        );
        let events = self.realms.events(
            self.extensions.events(
                self.oidc
                    .webhook
                    .clone()
                    .into_iter()
                    .fold(with_listeners, |events, webhook| {
                        events.with_sink(built_in_id(WEBHOOK_SINK), webhook)
                    }),
            ),
        );
        let oidc = OidcServices {
            mappers: self.realms.protocol_mappers(self.oidc.mappers.clone()),
            login: self.realms.login(
                self.oidc
                    .login
                    .clone()
                    .with_events(events.clone())
                    .with_validators(self.validators()),
            ),
            ..OidcServices::clone(&self.oidc)
        };
        Self {
            oidc: Arc::new(oidc),
            events,
            ..self
        }
    }

    pub fn extensions(&self) -> &Extensions {
        &self.extensions
    }

    /// The state running the components realms install with `realms`.
    #[must_use]
    pub fn with_realm_components(self, realms: RealmProviders) -> Self {
        Self { realms, ..self }.wired()
    }

    pub(crate) fn realm_components(&self) -> Arc<dyn RealmComponents> {
        self.realms.admin()
    }

    pub(crate) fn realm_providers(&self) -> &RealmProviders {
        &self.realms
    }

    /// The profile validators: the extensions' and those realms install.
    pub(crate) fn validators(&self) -> ValidatorRegistry {
        self.realms.validators(self.extensions.validators())
    }

    #[must_use]
    pub fn with_oidc(self, oidc: OidcServices) -> Self {
        Self {
            oidc: Arc::new(oidc),
            ..self
        }
        .wired()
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

    /// What `tenant` may use: its own limits, else the configured defaults.
    pub fn limits(&self, tenant: &Tenant) -> TenantLimits {
        tenant.limits.over(self.config.limits)
    }

    pub fn quotas(&self, tenant: &Tenant) -> Quotas {
        self.limits(tenant).quotas()
    }

    pub fn oidc(&self) -> &OidcServices {
        &self.oidc
    }

    /// Wakes the job that sends queued e-mails.
    pub fn outbox(&self) -> &OutboxWaker {
        &self.outbox
    }

    /// Started when the instance shuts down.
    pub fn draining(&self) -> &Draining {
        &self.draining
    }

    /// This instance's request buckets.
    pub fn limiter(&self) -> &RequestLimiter {
        &self.limiter
    }

    pub fn health(&self) -> &HealthBoard {
        &self.health
    }

    pub(crate) fn health_interval(&self) -> Duration {
        Duration::from_secs(self.config.health.interval_secs.get())
    }

    /// A monitor of the storage, the extensions' checks and, when the server runs any, its
    /// components, publishing to [`Self::health`]; add the cache, pool and jobs of the instance
    /// before spawning it.
    pub fn health_monitor(&self) -> HealthMonitor {
        let monitor = HealthMonitor::new(
            self.shared_store(),
            self.health.clone(),
            self.config.health.clone(),
        )
        .with_checks(self.extensions.health_checks().to_vec())
        .with_clock(ClockSkew::new(
            Arc::new(StorageClock(self.shared_store())),
            Duration::from_millis(self.config.health.max_clock_skew_millis.get()),
        ))
        .with_event_outbox(Duration::from_secs(
            self.config.jobs.events.interval_secs.get(),
        ));
        let components = &self.config.components;
        (components.directory.is_some()
            || !components.install.is_empty()
            || components.realms.enabled)
            .then(|| self.extensions.component_calls().clone())
            .into_iter()
            .fold(monitor, HealthMonitor::with_components)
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
