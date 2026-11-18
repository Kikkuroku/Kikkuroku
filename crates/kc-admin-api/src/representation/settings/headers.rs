use axum::http::HeaderValue;
use kc_model::realm::SecurityHeaders;
use kc_model::validation::{Refused, Validated, validated};
use kc_model::{Invalid, Realm};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::SettingsGroup;
use crate::vocabulary::{field, settings};

/// The security headers of the realm's pages; `null` leaves a header out.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct SecurityHeadersRepresentation {
    pub content_security_policy: Option<String>,
    pub content_security_policy_report_only: Option<String>,
    /// Kept for documents that carry it, but not sent: HSTS acts on the whole host, so the
    /// server's `http.strict_transport_security` decides it for every answer.
    pub strict_transport_security: Option<String>,
    pub x_frame_options: Option<String>,
    pub x_content_type_options: Option<String>,
    pub x_robots_tag: Option<String>,
    pub referrer_policy: Option<String>,
}

impl Default for SecurityHeadersRepresentation {
    fn default() -> Self {
        Self::read_headers(&SecurityHeaders::default())
    }
}

impl SecurityHeadersRepresentation {
    fn read_headers(headers: &SecurityHeaders) -> Self {
        Self {
            content_security_policy: headers.content_security_policy.clone(),
            content_security_policy_report_only: headers
                .content_security_policy_report_only
                .clone(),
            strict_transport_security: headers.strict_transport_security.clone(),
            x_frame_options: headers.x_frame_options.clone(),
            x_content_type_options: headers.x_content_type_options.clone(),
            x_robots_tag: headers.x_robots_tag.clone(),
            referrer_policy: headers.referrer_policy.clone(),
        }
    }

    fn members(&self) -> [(&'static str, Option<&str>); 7] {
        [
            (
                field::CONTENT_SECURITY_POLICY,
                self.content_security_policy.as_deref(),
            ),
            (
                field::CONTENT_SECURITY_POLICY_REPORT_ONLY,
                self.content_security_policy_report_only.as_deref(),
            ),
            (
                field::STRICT_TRANSPORT_SECURITY,
                self.strict_transport_security.as_deref(),
            ),
            (field::X_FRAME_OPTIONS, self.x_frame_options.as_deref()),
            (
                field::X_CONTENT_TYPE_OPTIONS,
                self.x_content_type_options.as_deref(),
            ),
            (field::X_ROBOTS_TAG, self.x_robots_tag.as_deref()),
            (field::REFERRER_POLICY, self.referrer_policy.as_deref()),
        ]
    }
}

/// `value` trimmed; blank values leave the header out.
fn sent(value: Option<String>) -> Option<String> {
    value
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
}

impl SettingsGroup for SecurityHeadersRepresentation {
    const SEGMENT: &'static str = settings::SECURITY_HEADERS;

    fn read(realm: &Realm) -> Self {
        Self::read_headers(&realm.headers)
    }

    /// Values must be valid HTTP header values.
    fn apply(self, realm: Realm) -> Validated<Realm> {
        let errors: Vec<Refused> = self
            .members()
            .into_iter()
            .filter_map(|(member, value)| value.map(|value| (member, value)))
            .filter(|(_, value)| HeaderValue::from_str(value.trim()).is_err())
            .map(|(member, value)| {
                Refused::new(
                    member,
                    Invalid::Malformed {
                        reason: value.to_owned(),
                    },
                )
            })
            .collect();
        let headers = SecurityHeaders {
            content_security_policy: sent(self.content_security_policy),
            content_security_policy_report_only: sent(self.content_security_policy_report_only),
            strict_transport_security: sent(self.strict_transport_security),
            x_frame_options: sent(self.x_frame_options),
            x_content_type_options: sent(self.x_content_type_options),
            x_robots_tag: sent(self.x_robots_tag),
            referrer_policy: sent(self.referrer_policy),
        };
        validated(Realm { headers, ..realm }, errors)
    }
}
