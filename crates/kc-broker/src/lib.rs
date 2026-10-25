mod accounts;
mod broker;
mod connector;
mod error;
mod first_login;
mod http;
mod identity;
mod login;
mod mapper;
mod query;
mod reauthentication;
pub mod vocabulary;

#[cfg(feature = "testkit")]
pub mod testkit;

pub use broker::{Arrival, Broker, BrokerContext, Started, endpoint_url};
pub use connector::{
    Connectors, IdentityProviderConnector, LoginCallback, LoginStart, OAuth2Connector,
    OidcConnector,
};
pub use error::{BrokerError, BrokerErrorKind, BrokerResult};
pub use first_login::{Candidates, Decision, Refusal, decide, new_user, updated_user, username};
pub use http::{HttpClient, HttpRequest, HttpResponse, NoHttp};
pub use identity::BrokeredIdentity;
pub use login::{
    LoginState, PendingLogin, broker_session, pending_link, take_pending_login,
    with_broker_session, with_pending_link, without_pending_link,
};
pub use mapper::{CustomIdpMapper, IdpMapper, IdpMappers, MappedUser, MapperPhase};
pub use reauthentication::reauthentication_flow;
