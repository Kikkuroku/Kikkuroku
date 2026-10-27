use std::time::Duration;

use async_trait::async_trait;
use kc_model::{ClientIdentifier, Secret, Username};

use super::request::BindingMessage;

/// Reaches the user's authentication device: tells it that a backchannel authentication
/// request awaits the user's decision. The device answers later at the callback endpoint.
#[async_trait]
pub trait AuthenticationChannel: Send + Sync {
    async fn request_authentication(&self, request: &ChannelRequest) -> ChannelDelivery;
}

/// What the authentication device needs to ask the user. `Debug` redacts the token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChannelRequest {
    /// Where the device posts the user's decision, with [`ChannelRequest::token`] as bearer
    /// token.
    pub callback_uri: String,
    /// Authenticates the decision; valid once, until the request expires.
    pub token: Secret,
    /// The user to ask.
    pub login_hint: Username,
    pub client_id: ClientIdentifier,
    /// The scopes the client gets, space-delimited.
    pub scope: String,
    pub consent: Consent,
    pub binding_message: Option<BindingMessage>,
    /// Space-delimited, as the client requested them.
    pub acr_values: Option<String>,
    /// How long the request waits for the decision.
    pub expires_in: Duration,
}

/// Whether the device asks the user to consent to the scopes before approving.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Consent {
    Required,
    NotRequired,
}

/// How the channel took a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ChannelDelivery {
    /// The device was told.
    Delivered,
    /// The channel turned the request down.
    Refused,
    /// The channel could not be reached or did not answer in time.
    Unreachable,
}

/// For deployments without an authentication channel: nothing is delivered, every request is
/// [`ChannelDelivery::Unreachable`].
#[derive(Debug, Clone, Copy, Default)]
pub struct NoAuthenticationChannel;

#[async_trait]
impl AuthenticationChannel for NoAuthenticationChannel {
    async fn request_authentication(&self, _: &ChannelRequest) -> ChannelDelivery {
        ChannelDelivery::Unreachable
    }
}
