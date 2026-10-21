use serde::{Deserialize, Serialize};

mod header {
    pub(super) const CONTENT_SECURITY_POLICY: &str = "Content-Security-Policy";
    pub(super) const CONTENT_SECURITY_POLICY_REPORT_ONLY: &str =
        "Content-Security-Policy-Report-Only";
    pub(super) const STRICT_TRANSPORT_SECURITY: &str = "Strict-Transport-Security";
    pub(super) const X_FRAME_OPTIONS: &str = "X-Frame-Options";
    pub(super) const X_CONTENT_TYPE_OPTIONS: &str = "X-Content-Type-Options";
    pub(super) const X_ROBOTS_TAG: &str = "X-Robots-Tag";
    pub(super) const REFERRER_POLICY: &str = "Referrer-Policy";
}

mod defaults {
    pub(super) const CONTENT_SECURITY_POLICY: &str =
        "frame-src 'self'; frame-ancestors 'self'; object-src 'none';";
    pub(super) const STRICT_TRANSPORT_SECURITY: &str = "max-age=31536000; includeSubDomains";
    pub(super) const X_FRAME_OPTIONS: &str = "SAMEORIGIN";
    pub(super) const X_CONTENT_TYPE_OPTIONS: &str = "nosniff";
    pub(super) const X_ROBOTS_TAG: &str = "none";
    pub(super) const REFERRER_POLICY: &str = "no-referrer";
}

/// `None`: the header is not sent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityHeaders {
    pub content_security_policy: Option<String>,
    pub content_security_policy_report_only: Option<String>,
    pub strict_transport_security: Option<String>,
    pub x_frame_options: Option<String>,
    pub x_content_type_options: Option<String>,
    pub x_robots_tag: Option<String>,
    pub referrer_policy: Option<String>,
}

impl SecurityHeaders {
    pub fn iter(&self) -> impl Iterator<Item = (&'static str, &str)> {
        [
            (
                header::CONTENT_SECURITY_POLICY,
                &self.content_security_policy,
            ),
            (
                header::CONTENT_SECURITY_POLICY_REPORT_ONLY,
                &self.content_security_policy_report_only,
            ),
            (
                header::STRICT_TRANSPORT_SECURITY,
                &self.strict_transport_security,
            ),
            (header::X_FRAME_OPTIONS, &self.x_frame_options),
            (header::X_CONTENT_TYPE_OPTIONS, &self.x_content_type_options),
            (header::X_ROBOTS_TAG, &self.x_robots_tag),
            (header::REFERRER_POLICY, &self.referrer_policy),
        ]
        .into_iter()
        .filter_map(|(name, value)| value.as_deref().map(|value| (name, value)))
    }
}

impl Default for SecurityHeaders {
    fn default() -> Self {
        Self {
            content_security_policy: Some(defaults::CONTENT_SECURITY_POLICY.to_owned()),
            content_security_policy_report_only: None,
            strict_transport_security: Some(defaults::STRICT_TRANSPORT_SECURITY.to_owned()),
            x_frame_options: Some(defaults::X_FRAME_OPTIONS.to_owned()),
            x_content_type_options: Some(defaults::X_CONTENT_TYPE_OPTIONS.to_owned()),
            x_robots_tag: Some(defaults::X_ROBOTS_TAG.to_owned()),
            referrer_policy: Some(defaults::REFERRER_POLICY.to_owned()),
        }
    }
}
