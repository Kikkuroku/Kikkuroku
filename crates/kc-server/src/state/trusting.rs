use std::sync::Arc;

use kc_authn::FlowEngine;
use kc_broker::{Broker, Connectors, IdpMappers, OAuth2Connector, OidcConnector, SamlConnector};
use kc_core::{BreachSource, EventSink};
use kc_email::{SmtpSenders, TrustAnchors};
use kc_login::LoginService;
use kc_net::Destinations;
use kc_oidc::client_auth::JwksResolver;
use kc_oidc::grant::{Grant, JwtBearerGrant, ProviderKeys};

use crate::authentication_channel::HttpAuthenticationChannel;
use crate::backchannel::HttpBackchannelNotifier;
use crate::config::{BrokeringConfig, ServerConfig};
use crate::extension::Extensions;
use crate::jwks::HttpJwks;
use crate::paths::{OIDC, oidc};
use crate::provider_http::ProviderHttp;
use crate::pwned_passwords::PwnedPasswords;
use crate::smtp_tokens::HttpSmtpTokens;
use crate::webhook::WebhookSink;

use super::oidc::OidcServices;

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
pub(super) fn jwt_bearer(keys: Arc<dyn ProviderKeys>) -> Arc<dyn Grant> {
    Arc::new(JwtBearerGrant::new(keys).with_audience_path([OIDC, oidc::TOKEN].concat()))
}

impl OidcServices {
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
