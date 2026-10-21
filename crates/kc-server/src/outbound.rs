//! Outbound HTTP of the port adapters.

use std::time::Duration;

use reqwest::redirect::Policy;

pub(crate) const HTTPS: &str = "https";
const USER_AGENT: &str = concat!(env!("CARGO_PKG_NAME"), "/", env!("CARGO_PKG_VERSION"));

/// A client that never follows redirects and gives up on a request after `timeout`.
pub(crate) fn client(timeout: Duration) -> reqwest::Result<reqwest::Client> {
    reqwest::Client::builder()
        .redirect(Policy::none())
        .timeout(timeout)
        .user_agent(USER_AGENT)
        .build()
}
