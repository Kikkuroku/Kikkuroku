use kc_model::{Client, RequestObjectRequirement};

use crate::authorize::RequestForm;
use crate::vocabulary::client_policy as refusal;

use super::executor::{PolicyExecutor, required, setting, with_oidc};
use super::{PolicyEvent, Setup};

pub(super) struct Pkce(pub(super) bool);

impl PolicyExecutor for Pkce {
    fn configured(&self, client: Client, _: &Setup<'_>) -> Client {
        if self.0 {
            with_oidc(client, |settings| kc_model::OidcSettings {
                require_pkce: true,
                ..settings
            })
        } else {
            client
        }
    }

    fn check(&self, event: &PolicyEvent<'_>) -> Result<(), &'static str> {
        match event {
            PolicyEvent::Configure { client, .. } => required(
                client.is_public() || setting(client, |settings| settings.require_pkce),
                refusal::PKCE,
            ),
            PolicyEvent::Authorize { request, .. } | PolicyEvent::PushedRequest { request, .. } => {
                required(
                    request
                        .oidc()
                        .is_some_and(|oidc| oidc.code_challenge.is_some()),
                    refusal::PKCE,
                )
            }
            PolicyEvent::Token { .. }
            | PolicyEvent::Logout { .. }
            | PolicyEvent::Revocation { .. } => Ok(()),
        }
    }
}

pub(super) struct Pushed(pub(super) bool);

impl PolicyExecutor for Pushed {
    fn configured(&self, client: Client, _: &Setup<'_>) -> Client {
        if self.0 {
            with_oidc(client, |settings| kc_model::OidcSettings {
                require_par: true,
                ..settings
            })
        } else {
            client
        }
    }

    fn check(&self, event: &PolicyEvent<'_>) -> Result<(), &'static str> {
        match event {
            PolicyEvent::Configure { client, .. } => required(
                setting(client, |settings| settings.require_par),
                refusal::PUSHED,
            ),
            PolicyEvent::Authorize { pushed, .. } => required(*pushed, refusal::PUSHED),
            PolicyEvent::PushedRequest { .. }
            | PolicyEvent::Token { .. }
            | PolicyEvent::Logout { .. }
            | PolicyEvent::Revocation { .. } => Ok(()),
        }
    }
}

pub(super) struct Objects(pub(super) bool);

impl PolicyExecutor for Objects {
    fn configured(&self, client: Client, _: &Setup<'_>) -> Client {
        if self.0 {
            with_oidc(client, |settings| kc_model::OidcSettings {
                request_objects: kc_model::RequestObjects {
                    requirement: RequestObjectRequirement::Required,
                    ..settings.request_objects
                },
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
                    settings.request_objects.requirement == RequestObjectRequirement::Required
                }),
                refusal::REQUEST_OBJECTS,
            ),
            PolicyEvent::Authorize { form, .. } | PolicyEvent::PushedRequest { form, .. } => {
                required(*form == RequestForm::SignedObject, refusal::REQUEST_OBJECTS)
            }
            PolicyEvent::Token { .. }
            | PolicyEvent::Logout { .. }
            | PolicyEvent::Revocation { .. } => Ok(()),
        }
    }
}
