use kc_model::vocabulary::SERVICE_ACCOUNT_PREFIX;
use kc_model::{
    Client, RealmContext, Timestamp, User, UserId, UserOrigin, Username, ValidationError,
};

/// The service account user of `client`, named after its `client_id`.
///
/// # Errors
/// When the prefixed `client_id` is not a valid username.
pub fn service_account(
    realm: RealmContext,
    client: &Client,
    id: UserId,
    now: Timestamp,
) -> Result<User, ValidationError> {
    Username::parse(&[SERVICE_ACCOUNT_PREFIX, client.client_id.as_str()].concat()).map(|username| {
        User::new(id, realm, username, now).with_origin(UserOrigin::ServiceAccount(client.id))
    })
}
