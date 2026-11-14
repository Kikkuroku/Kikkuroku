use std::fmt;
use std::sync::Arc;

use kc_authn::FlowEngine;
use kc_core::EventSink;
use kc_email::{EmailRenderer, SenderSource, SmtpSenders, TrustAnchors};
use kc_login::LoginService;
use kc_net::Destinations;
use kc_oidc::client_auth::{JwksResolver, NoRemoteJwks};
use kc_oidc::grant::ciba::{
    AuthenticationChannel, ClientNotifier, NoAuthenticationChannel, NoClientNotifier,
};
use kc_oidc::grant::{NoProviderKeys, TokenEndpoint};
use kc_oidc::logout::{BackchannelNotifier, NoBackchannel};
use kc_oidc::registration::HostResolver;
use kc_oidc::{KeySource, MapperRegistry};

use crate::client_certificates::ClientCertificates;
use crate::config::ServerConfig;
use crate::extension::Extensions;
use crate::hosts::SystemHosts;
use crate::keys::CachedKeys;
use crate::theme::ThemeCell;

use super::trusting::jwt_bearer;
use super::{KEY_RING_CAPACITY, built_in_emails};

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

impl fmt::Debug for OidcServices {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OidcServices")
            .field("tokens", &self.tokens)
            .field("mappers", &self.mappers)
            .finish_non_exhaustive()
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
}
