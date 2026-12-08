mod backchannel;
mod frontchannel;
mod request;
mod session;
mod token;

use url::Url;

pub use self::backchannel::{
    BackchannelDelivery, BackchannelNotifier, BackchannelOutcome, BackchannelReport,
    BackchannelTarget, NoBackchannel, notify_backchannel,
};
pub use self::frontchannel::{FrontchannelTarget, SamlParticipant};
pub use self::request::{HintAge, IdTokenHint, LogoutDecision, LogoutRequest, PostLogoutRedirect};
pub use self::session::{
    ClientLoggedOut, LoggedOut, SessionScope, log_out_client, log_out_session, log_out_user,
};
pub use self::token::log_out_with_refresh_token;

/// `url` with `pairs` appended to its query.
fn with_query(url: &Url, pairs: &[(&str, &str)]) -> Url {
    // Reparsing a serialized URL cannot fail.
    Url::parse_with_params(url.as_str(), pairs).unwrap_or_else(|_| url.clone())
}
