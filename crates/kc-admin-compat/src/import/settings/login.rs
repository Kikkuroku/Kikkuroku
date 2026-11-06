use kc_admin_api::representation::settings::{
    EmailUsageRepresentation, LoginSettingsRepresentation,
};
use serde::Deserialize;

/// Keycloak's login switches.
#[derive(Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub(crate) struct KcLogin {
    registration_allowed: Option<bool>,
    registration_email_as_username: Option<bool>,
    verify_email: Option<bool>,
    login_with_email_allowed: Option<bool>,
    duplicate_emails_allowed: Option<bool>,
    reset_password_allowed: Option<bool>,
    edit_username_allowed: Option<bool>,
}

impl KcLogin {
    /// The native group, if the export sets any of it. The e-mail as username wins over shared
    /// e-mails, which Keycloak refuses together.
    pub(crate) fn group(&self) -> Option<LoginSettingsRepresentation> {
        let on = |switch: Option<bool>| switch == Some(true);
        (*self != Self::default()).then(|| LoginSettingsRepresentation {
            user_registration: on(self.registration_allowed),
            verify_email: on(self.verify_email),
            reset_password: on(self.reset_password_allowed),
            edit_username: on(self.edit_username_allowed),
            email: if on(self.registration_email_as_username) {
                EmailUsageRepresentation::AsUsername
            } else if on(self.duplicate_emails_allowed) {
                EmailUsageRepresentation::Shared
            } else {
                EmailUsageRepresentation::Unique {
                    login_with_email: self.login_with_email_allowed != Some(false),
                }
            },
        })
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;

    fn group(export: Value) -> Option<LoginSettingsRepresentation> {
        serde_json::from_value::<KcLogin>(export).unwrap().group()
    }

    #[test]
    fn switches_carry_over() {
        let read = group(json!({
            "registrationAllowed": true, "verifyEmail": true, "resetPasswordAllowed": true,
            "editUsernameAllowed": false, "loginWithEmailAllowed": false,
        }))
        .unwrap();
        assert!(read.user_registration && read.verify_email && read.reset_password);
        assert!(!read.edit_username);
        assert_eq!(
            read.email,
            EmailUsageRepresentation::Unique {
                login_with_email: false
            }
        );
    }

    #[test]
    fn e_mail_usage_follows_keycloak_s_switches() {
        let usage = |export: Value| group(export).unwrap().email;
        assert_eq!(
            usage(json!({"registrationEmailAsUsername": true, "duplicateEmailsAllowed": true})),
            EmailUsageRepresentation::AsUsername
        );
        assert_eq!(
            usage(json!({"duplicateEmailsAllowed": true})),
            EmailUsageRepresentation::Shared
        );
        assert_eq!(
            usage(json!({"verifyEmail": false})),
            EmailUsageRepresentation::Unique {
                login_with_email: true
            }
        );
        assert_eq!(group(json!({})), None);
    }
}
