mod applications;
mod consent;
mod credentials;
mod linked_accounts;
mod organizations;
mod profile;
mod sessions;

use crate::openapi::Api;
use crate::vocabulary::path;

pub(crate) fn api() -> Api {
    profile::routes()
        .merge(credentials::routes())
        .merge(sessions::routes())
        .merge(applications::routes())
        .merge(linked_accounts::routes())
        .merge(organizations::routes())
}

/// The path of `segments` below the account API's base.
fn route(segments: &[&str]) -> String {
    segments
        .iter()
        .flat_map(|segment| [path::SEPARATOR, segment])
        .fold(path::BASE.to_owned(), |path, part| path + part)
}
