use std::collections::BTreeMap;

use kc_admin_api::representation::settings::SecurityHeadersRepresentation;
use serde::Deserialize;

use crate::vocabulary::realm_setting::header;

/// Keycloak's `browserSecurityHeaders`.
#[derive(Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub(crate) struct KcHeaders {
    browser_security_headers: Option<BTreeMap<String, String>>,
}

impl KcHeaders {
    /// The native group, if the export sets the headers. An empty value sends no header, a
    /// header the export leaves out keeps the native default; headers keycloak-rs does not send
    /// (Keycloak's former `xXSSProtection`) are left out.
    pub(crate) fn group(&self) -> Option<SecurityHeadersRepresentation> {
        self.browser_security_headers.as_ref().map(|headers| {
            let defaults = SecurityHeadersRepresentation::default();
            let value = |key: &str, default: Option<String>| {
                headers.get(key).map_or(default, |value| {
                    Some(value.clone()).filter(|value| !value.is_empty())
                })
            };
            SecurityHeadersRepresentation {
                content_security_policy: value(
                    header::CONTENT_SECURITY_POLICY,
                    defaults.content_security_policy,
                ),
                content_security_policy_report_only: value(
                    header::CONTENT_SECURITY_POLICY_REPORT_ONLY,
                    defaults.content_security_policy_report_only,
                ),
                strict_transport_security: value(
                    header::STRICT_TRANSPORT_SECURITY,
                    defaults.strict_transport_security,
                ),
                x_frame_options: value(header::X_FRAME_OPTIONS, defaults.x_frame_options),
                x_content_type_options: value(
                    header::X_CONTENT_TYPE_OPTIONS,
                    defaults.x_content_type_options,
                ),
                x_robots_tag: value(header::X_ROBOTS_TAG, defaults.x_robots_tag),
                referrer_policy: value(header::REFERRER_POLICY, defaults.referrer_policy),
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;

    fn group(export: Value) -> Option<SecurityHeadersRepresentation> {
        serde_json::from_value::<KcHeaders>(export).unwrap().group()
    }

    #[test]
    fn headers_carry_over_and_empty_ones_are_not_sent() {
        let read = group(json!({"browserSecurityHeaders": {
            "contentSecurityPolicy": "frame-ancestors 'none'", "xFrameOptions": "DENY",
            "xRobotsTag": "", "xXSSProtection": "1; mode=block",
        }}))
        .unwrap();
        let defaults = SecurityHeadersRepresentation::default();
        assert_eq!(
            read,
            SecurityHeadersRepresentation {
                content_security_policy: Some("frame-ancestors 'none'".to_owned()),
                x_frame_options: Some("DENY".to_owned()),
                x_robots_tag: None,
                ..defaults
            }
        );
        assert_eq!(group(json!({})), None);
    }
}
