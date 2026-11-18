use std::collections::BTreeSet;

use kc_core::AdminUi;
use kc_model::ValidationError;
use kc_model::vocabulary::url_scheme;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use url::Url;

const FIELD: &str = "admin UI URI";

/// The browser admin UI: where the `admin-ui` client of every admin realm may send browsers,
/// and so the origins the admin API answers CORS for. Nowhere by default.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct AdminUiConfig {
    /// Where the admin UI receives authorization codes, compared exactly, e.g.
    /// `https://admin.example.com/ds/prod/callback`. Their origins may call the admin API from
    /// browsers. Empty, the `admin-ui` client signs nobody in.
    pub redirect_uris: BTreeSet<BrowserUrl>,
    /// Where browsers may go after signing out of the admin UI.
    pub post_logout_redirect_uris: BTreeSet<BrowserUrl>,
}

impl AdminUiConfig {
    pub fn admin_ui(&self) -> AdminUi {
        let urls = |set: &BTreeSet<BrowserUrl>| set.iter().map(|url| url.0.clone()).collect();
        AdminUi {
            redirect_uris: urls(&self.redirect_uris),
            post_logout_redirect_uris: urls(&self.post_logout_redirect_uris),
        }
    }
}

/// An `http` or `https` URL without a fragment, written as `url` writes it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema)]
#[serde(try_from = "String", into = "String")]
pub struct BrowserUrl(Url);

impl TryFrom<String> for BrowserUrl {
    type Error = ValidationError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        let invalid = |reason: &'static str| ValidationError::malformed(FIELD, reason);
        let url = Url::parse(&value).map_err(|_| invalid("not a URL"))?;
        if ![url_scheme::HTTPS, url_scheme::HTTP].contains(&url.scheme()) {
            Err(invalid("expected http or https"))
        } else if url.fragment().is_some() {
            Err(invalid("a fragment is not allowed"))
        } else {
            Ok(Self(url))
        }
    }
}

impl From<BrowserUrl> for String {
    fn from(value: BrowserUrl) -> Self {
        value.0.into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn admin_ui_uris_are_http_urls_without_fragments() {
        for refused in [
            "javascript:alert(1)",
            "com.example.app:/callback",
            "https://admin.example.com/callback#fragment",
            "/ds/prod/callback",
        ] {
            assert!(
                BrowserUrl::try_from(refused.to_owned()).is_err(),
                "{refused}"
            );
        }
        let config: AdminUiConfig = serde_json::from_value(serde_json::json!({
            "redirect_uris": ["https://admin.example.com/ds/prod/callback"],
        }))
        .unwrap();
        let ui = config.admin_ui();
        assert_eq!(
            ui.redirect_uris,
            BTreeSet::from([Url::parse("https://admin.example.com/ds/prod/callback").unwrap()])
        );
        assert!(ui.post_logout_redirect_uris.is_empty());
    }
}
