//! Helpers the test modules share.

use kc_model::User;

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
