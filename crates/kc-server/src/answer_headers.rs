//! Headers every answer of the public listener carries unless its route set its own; pages set
//! their realm's.

use axum::http::HeaderValue;
use axum::http::header::{
    CONTENT_SECURITY_POLICY, STRICT_TRANSPORT_SECURITY, X_CONTENT_TYPE_OPTIONS,
};
use tower_http::set_header::SetResponseHeaderLayer;

use crate::config::{HttpConfig, StrictTransportConfig};

mod directive {
    pub(super) const MAX_AGE: &str = "max-age=";
    pub(super) const INCLUDE_SUBDOMAINS: &str = "includeSubDomains";
    pub(super) const SEPARATOR: &str = "; ";
}

const NOSNIFF: HeaderValue = HeaderValue::from_static("nosniff");
const NOT_FRAMED: HeaderValue = HeaderValue::from_static("frame-ancestors 'none'");

pub(crate) fn nosniff() -> SetResponseHeaderLayer<HeaderValue> {
    SetResponseHeaderLayer::if_not_present(X_CONTENT_TYPE_OPTIONS, NOSNIFF)
}

/// Lets no page frame the answer.
pub(crate) fn not_framed() -> SetResponseHeaderLayer<HeaderValue> {
    SetResponseHeaderLayer::if_not_present(CONTENT_SECURITY_POLICY, NOT_FRAMED)
}

pub(crate) fn strict_transport(http: &HttpConfig) -> SetResponseHeaderLayer<Option<HeaderValue>> {
    SetResponseHeaderLayer::if_not_present(STRICT_TRANSPORT_SECURITY, strict_transport_policy(http))
}

/// `http.strict_transport_security`, when clients reach the server over https.
fn strict_transport_policy(http: &HttpConfig) -> Option<HeaderValue> {
    http.strict_transport_security
        .filter(|_| http.public_url.is_https())
        .and_then(policy)
}

fn policy(config: StrictTransportConfig) -> Option<HeaderValue> {
    let max_age = [directive::MAX_AGE, &config.max_age_secs.to_string()].concat();
    let directives = if config.include_subdomains {
        [max_age.as_str(), directive::INCLUDE_SUBDOMAINS].join(directive::SEPARATOR)
    } else {
        max_age
    };
    HeaderValue::try_from(directives).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::PublicUrl;

    #[test]
    fn hsts_follows_the_configuration_over_https_only() {
        let https = |strict_transport_security| HttpConfig {
            public_url: PublicUrl::parse("https://auth.example").unwrap(),
            strict_transport_security,
            ..HttpConfig::default()
        };
        assert_eq!(
            strict_transport_policy(&https(Some(StrictTransportConfig::default()))).unwrap(),
            "max-age=31536000; includeSubDomains"
        );
        assert_eq!(
            strict_transport_policy(&https(Some(StrictTransportConfig {
                max_age_secs: 600,
                include_subdomains: false,
            })))
            .unwrap(),
            "max-age=600"
        );
        assert_eq!(strict_transport_policy(&https(None)), None);
        assert_eq!(
            strict_transport_policy(&HttpConfig::default()),
            None,
            "plain http"
        );
    }
}
