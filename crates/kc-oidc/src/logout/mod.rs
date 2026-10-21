mod request;

use url::Url;

pub use self::request::{IdTokenHint, LogoutDecision, LogoutRequest, PostLogoutRedirect};

/// `url` with `pairs` appended to its query.
fn with_query(url: &Url, pairs: &[(&str, &str)]) -> Url {
    // Reparsing a serialized URL cannot fail.
    Url::parse_with_params(url.as_str(), pairs).unwrap_or_else(|_| url.clone())
}
