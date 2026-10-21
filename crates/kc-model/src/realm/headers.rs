use serde::{Deserialize, Serialize};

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
            ("Content-Security-Policy", &self.content_security_policy),
            (
                "Content-Security-Policy-Report-Only",
                &self.content_security_policy_report_only,
            ),
            ("Strict-Transport-Security", &self.strict_transport_security),
            ("X-Frame-Options", &self.x_frame_options),
            ("X-Content-Type-Options", &self.x_content_type_options),
            ("X-Robots-Tag", &self.x_robots_tag),
            ("Referrer-Policy", &self.referrer_policy),
        ]
        .into_iter()
        .filter_map(|(name, value)| value.as_deref().map(|value| (name, value)))
    }
}

impl Default for SecurityHeaders {
    fn default() -> Self {
        Self {
            content_security_policy: Some(
                "frame-src 'self'; frame-ancestors 'self'; object-src 'none';".to_owned(),
            ),
            content_security_policy_report_only: None,
            strict_transport_security: Some("max-age=31536000; includeSubDomains".to_owned()),
            x_frame_options: Some("SAMEORIGIN".to_owned()),
            x_content_type_options: Some("nosniff".to_owned()),
            x_robots_tag: Some("none".to_owned()),
            referrer_policy: Some("no-referrer".to_owned()),
        }
    }
}
