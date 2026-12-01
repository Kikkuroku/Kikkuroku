#![cfg_attr(
    test,
    allow(clippy::arithmetic_side_effects, reason = "tests fail by panicking")
)]

mod accounts;
mod broker;
mod connector;
mod error;
pub mod first_login;
mod http;
mod identity;
mod link_action;
mod login;
mod mapper;
pub mod preset;
mod profile;
mod query;
mod retrieval;
mod tokens;
pub mod vocabulary;

#[cfg(feature = "testkit")]
#[allow(
    clippy::arithmetic_side_effects,
    reason = "test support fails by panicking"
)]
pub mod testkit;

pub use broker::{
    Arrival, Broker, BrokerContext, Refusal, Started, endpoint_url, logout_response_url,
};
pub use connector::{
    Connectors, IdentityProviderConnector, LoginCallback, LoginStart, LogoutNotice, LogoutStart,
    OAuth2Connector, OidcConnector, RequestedLogout, SamlConnector, TokenRefresh,
};
pub use error::{BrokerError, BrokerErrorKind, BrokerResult};
pub use first_login::{
    FirstLogin, first_login, with_first_login, with_first_login_steps, without_first_login,
};
pub use http::{HttpClient, HttpRequest, HttpResponse, NoHttp};
pub use identity::BrokeredIdentity;
pub use link_action::{LinkIdentityProvider, with_link_action};
pub use login::{
    LoginState, PendingLogin, broker_session, post_login, provider_authenticated_at,
    take_pending_login, with_broker_session, with_post_login, with_provider_authentication,
    without_post_login,
};
pub use mapper::{
    CustomIdpMapper, IdpMapper, IdpMappers, MappedUser, MapperPhase, RealmIdpMappers, session_notes,
};
pub use preset::{PresetClient, PresetError, PresetParameter, Presets, ProviderPreset};
pub use profile::{new_user, updated_user, username};
pub use retrieval::StoredTokens;
pub use tokens::ProviderTokens;
