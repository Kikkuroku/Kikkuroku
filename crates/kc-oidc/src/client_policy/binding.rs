use std::collections::BTreeSet;

use kc_model::realm::ClientAuthMethod;
use kc_model::{CertificateBinding, Client, ClientAuthentication};

use crate::vocabulary::client_policy as refusal;

use super::executor::{PolicyExecutor, required, setting, with_oidc};
use super::{PolicyEvent, Setup};

pub(super) struct Authenticators<'a>(pub(super) &'a BTreeSet<ClientAuthMethod>);

impl PolicyExecutor for Authenticators<'_> {
    fn check(&self, event: &PolicyEvent<'_>) -> Result<(), &'static str> {
        if let PolicyEvent::Logout { .. } = event {
            return Ok(());
        }
        let method = match &event.client().authentication {
            ClientAuthentication::None => ClientAuthMethod::None,
            ClientAuthentication::ClientSecret(_) => ClientAuthMethod::ClientSecret,
            ClientAuthentication::PrivateKeyJwt(_) => ClientAuthMethod::PrivateKeyJwt,
            ClientAuthentication::TlsClientAuth(_) => ClientAuthMethod::TlsClientAuth,
            ClientAuthentication::SelfSignedTlsClientAuth(_) => {
                ClientAuthMethod::SelfSignedTlsClientAuth
            }
        };
        required(self.0.contains(&method), refusal::AUTHENTICATOR)
    }
}

pub(super) struct Dpop(pub(super) bool);

impl PolicyExecutor for Dpop {
    fn configured(&self, client: Client, _: &Setup<'_>) -> Client {
        if self.0 {
            with_oidc(client, |settings| kc_model::OidcSettings {
                require_dpop: true,
                ..settings
            })
        } else {
            client
        }
    }

    fn check(&self, event: &PolicyEvent<'_>) -> Result<(), &'static str> {
        match event {
            PolicyEvent::Configure { client, .. } => required(
                setting(client, |settings| settings.require_dpop),
                refusal::DPOP,
            ),
            PolicyEvent::Token { dpop, .. } | PolicyEvent::Revocation { dpop, .. } => {
                required(*dpop, refusal::DPOP)
            }
            PolicyEvent::Authorize { .. }
            | PolicyEvent::PushedRequest { .. }
            | PolicyEvent::Logout { .. } => Ok(()),
        }
    }
}

pub(super) struct HolderOfKey(pub(super) bool);

impl PolicyExecutor for HolderOfKey {
    fn configured(&self, client: Client, _: &Setup<'_>) -> Client {
        if self.0 {
            with_oidc(client, |settings| kc_model::OidcSettings {
                certificate_binding: CertificateBinding::Required,
                ..settings
            })
        } else {
            client
        }
    }

    fn check(&self, event: &PolicyEvent<'_>) -> Result<(), &'static str> {
        match event {
            PolicyEvent::Configure { client, .. } => required(
                setting(client, |settings| {
                    settings.certificate_binding == CertificateBinding::Required
                }),
                refusal::HOLDER_OF_KEY,
            ),
            PolicyEvent::Token { certificate, .. }
            | PolicyEvent::Revocation { certificate, .. } => {
                required(*certificate, refusal::HOLDER_OF_KEY)
            }
            PolicyEvent::Authorize { .. }
            | PolicyEvent::PushedRequest { .. }
            | PolicyEvent::Logout { .. } => Ok(()),
        }
    }
}
