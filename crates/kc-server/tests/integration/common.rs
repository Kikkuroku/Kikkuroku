//! Helpers the test modules share.

use kc_model::User;
use kc_server::config::OutboundConfig;

/// The domain of the addresses [`complete_profile`] gives users.
const EMAIL_DOMAIN: &str = "@example.com";
const FIRST_NAME: &str = "Test";
const LAST_NAME: &str = "User";

/// `user` with the attributes the default user profile requires, where it has none: an
/// address after its username, and a name.
pub(crate) fn complete_profile(user: User) -> User {
    let named = User {
        first_name: user
            .first_name
            .clone()
            .or_else(|| Some(FIRST_NAME.to_owned())),
        last_name: user
            .last_name
            .clone()
            .or_else(|| Some(LAST_NAME.to_owned())),
        ..user
    };
    if named.email.is_some() {
        named
    } else {
        let address = [named.username.as_str(), EMAIL_DOMAIN].concat();
        named.with_email(address.parse().unwrap(), true)
    }
}

/// Outbound requests to the test's own servers on the loopback interface.
pub(crate) fn loopback() -> OutboundConfig {
    OutboundConfig {
        allowed_networks: ["127.0.0.0/8", "::1/128"]
            .into_iter()
            .map(|network| network.parse().unwrap())
            .collect(),
    }
}
