mod credentials;
mod profile;

use crate::openapi::Api;
use crate::vocabulary::path;

pub(crate) fn api() -> Api {
    profile::routes().merge(credentials::routes())
}

/// The path of `segments` below the account API's base.
fn route(segments: &[&str]) -> String {
    segments
        .iter()
        .flat_map(|segment| [path::SEPARATOR, segment])
        .fold(path::BASE.to_owned(), |path, part| path + part)
}
