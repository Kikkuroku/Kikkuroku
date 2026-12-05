use std::net::IpAddr;

use kc_model::{Client, WebOrigins};
use url::{Host, Url};

use crate::vocabulary::client_policy as refusal;

use super::PolicyEvent;
use super::executor::{PolicyExecutor, required, setting};

const HTTPS: &str = "https";

const HTTP: &str = "http";

pub(super) struct SecureUris(pub(super) bool);

impl SecureUris {
    fn secure(&self, uri: &Url) -> bool {
        let loopback = match uri.host() {
            Some(Host::Ipv4(address)) => IpAddr::V4(address).is_loopback(),
            Some(Host::Ipv6(address)) => IpAddr::V6(address).is_loopback(),
            Some(Host::Domain(_)) | None => false,
        };
        uri.scheme() == HTTPS || (self.0 && loopback && uri.scheme() == HTTP)
    }
}

impl PolicyExecutor for SecureUris {
    fn check(&self, event: &PolicyEvent<'_>) -> Result<(), &'static str> {
        let secure = match event {
            PolicyEvent::Configure { client, .. } => {
                client_uris(client).iter().all(|uri| self.secure(uri))
            }
            PolicyEvent::Authorize { request, .. } | PolicyEvent::PushedRequest { request, .. } => {
                request
                    .oidc()
                    .is_none_or(|oidc| self.secure(&oidc.redirect_uri))
            }
            PolicyEvent::Logout { redirect, .. } => redirect.is_none_or(|uri| self.secure(uri)),
            PolicyEvent::Token { .. } | PolicyEvent::Revocation { .. } => true,
        };
        required(secure, refusal::CLIENT_URIS)
    }
}

/// Every URI `client` names: the URLs it names and its web origins.
fn client_uris(client: &Client) -> Vec<Url> {
    let origins = client
        .oidc()
        .into_iter()
        .flat_map(|settings| match &settings.web_origins {
            WebOrigins::Listed(origins) => origins
                .iter()
                .filter_map(|origin| Url::parse(origin.as_str()).ok())
                .collect(),
            WebOrigins::FromRedirectUris => Vec::new(),
        });
    client.named_urls().cloned().chain(origins).collect()
}

pub(super) struct SecureLogout(pub(super) bool);

impl PolicyExecutor for SecureLogout {
    fn check(&self, event: &PolicyEvent<'_>) -> Result<(), &'static str> {
        let (PolicyEvent::Configure { client, .. } | PolicyEvent::Logout { client, .. }) = event
        else {
            return Ok(());
        };
        required(
            self.0
                || setting(client, |settings| {
                    settings.frontchannel_logout_url.is_none()
                }),
            refusal::FRONTCHANNEL_LOGOUT,
        )
    }
}
