use std::collections::BTreeSet;

use kc_model::Client;
use kc_model::realm::SignatureAlgorithm;

use crate::vocabulary::client_policy as refusal;

use super::executor::{PolicyExecutor, required, with_oidc};
use super::{PolicyEvent, Setup};

pub(super) struct Consent(pub(super) bool);

impl PolicyExecutor for Consent {
    fn configured(&self, client: Client, _: &Setup<'_>) -> Client {
        Client {
            consent_required: client.consent_required || self.0,
            ..client
        }
    }

    fn check(&self, event: &PolicyEvent<'_>) -> Result<(), &'static str> {
        match event {
            PolicyEvent::Configure { client, .. } => {
                required(client.consent_required, refusal::CONSENT)
            }
            PolicyEvent::Authorize { .. }
            | PolicyEvent::PushedRequest { .. }
            | PolicyEvent::Token { .. }
            | PolicyEvent::Logout { .. }
            | PolicyEvent::Revocation { .. } => Ok(()),
        }
    }
}

pub(super) struct NoFullScope(pub(super) bool);

impl PolicyExecutor for NoFullScope {
    fn configured(&self, client: Client, _: &Setup<'_>) -> Client {
        Client {
            full_scope_allowed: client.full_scope_allowed && !self.0,
            ..client
        }
    }

    fn check(&self, event: &PolicyEvent<'_>) -> Result<(), &'static str> {
        match event {
            PolicyEvent::Configure { client, .. } => {
                required(!client.full_scope_allowed, refusal::FULL_SCOPE)
            }
            PolicyEvent::Authorize { .. }
            | PolicyEvent::PushedRequest { .. }
            | PolicyEvent::Token { .. }
            | PolicyEvent::Logout { .. }
            | PolicyEvent::Revocation { .. } => Ok(()),
        }
    }
}

pub(super) struct Confidential;

impl PolicyExecutor for Confidential {
    fn check(&self, event: &PolicyEvent<'_>) -> Result<(), &'static str> {
        match event {
            PolicyEvent::Logout { .. } | PolicyEvent::Revocation { .. } => Ok(()),
            _ => required(!event.client().is_public(), refusal::CONFIDENTIAL),
        }
    }
}

pub(super) struct Algorithms<'a> {
    pub(super) allowed: &'a BTreeSet<SignatureAlgorithm>,
    pub(super) default: Option<SignatureAlgorithm>,
}

impl PolicyExecutor for Algorithms<'_> {
    fn configured(&self, client: Client, _: &Setup<'_>) -> Client {
        let Some(default) = self.default else {
            return client;
        };
        with_oidc(client, |settings| kc_model::OidcSettings {
            signature_algorithm: settings.signature_algorithm.or(Some(default)),
            authorization_response_algorithm: settings
                .authorization_response_algorithm
                .or(Some(default)),
            request_objects: kc_model::RequestObjects {
                signing_algorithm: settings.request_objects.signing_algorithm.or(Some(default)),
                ..settings.request_objects
            },
            ..settings
        })
    }

    fn check(&self, event: &PolicyEvent<'_>) -> Result<(), &'static str> {
        let PolicyEvent::Configure { client, .. } = event else {
            return Ok(());
        };
        let allowed = client.oidc().is_none_or(|settings| {
            [
                settings.signature_algorithm,
                settings.authorization_response_algorithm,
                settings.request_objects.signing_algorithm,
            ]
            .into_iter()
            .flatten()
            .all(|algorithm| self.allowed.contains(&algorithm))
        });
        required(allowed, refusal::ALGORITHMS)
    }
}

pub(super) struct SignedResponses;

impl PolicyExecutor for SignedResponses {
    fn check(&self, event: &PolicyEvent<'_>) -> Result<(), &'static str> {
        event.authorization_request().map_or(Ok(()), |request| {
            required(
                request
                    .oidc()
                    .is_some_and(|oidc| oidc.response_jwt.is_some()),
                refusal::SIGNED_RESPONSES,
            )
        })
    }
}
