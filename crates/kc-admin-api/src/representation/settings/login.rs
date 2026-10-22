use kc_model::Realm;
use kc_model::realm::{EmailUsage, LoginSettings};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::SettingsGroup;
use crate::error::FieldErrors;
use crate::representation::yes;
use crate::vocabulary::settings;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
#[expect(clippy::struct_excessive_bools, reason = "independent feature toggles")]
pub struct LoginSettingsRepresentation {
    pub user_registration: bool,
    pub verify_email: bool,
    pub reset_password: bool,
    pub edit_username: bool,
    pub email: EmailUsageRepresentation,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(
    tag = "usage",
    rename_all = "snake_case",
    deny_unknown_fields,
    rename_all_fields = "camelCase"
)]
pub enum EmailUsageRepresentation {
    /// The e-mail is the username.
    AsUsername,
    /// E-mails are unique within the realm.
    Unique {
        #[serde(default = "yes")]
        login_with_email: bool,
    },
    /// Users may share an e-mail; it cannot be used to sign in.
    Shared,
}

impl Default for EmailUsageRepresentation {
    fn default() -> Self {
        EmailUsage::default().into()
    }
}

impl From<EmailUsage> for EmailUsageRepresentation {
    fn from(usage: EmailUsage) -> Self {
        match usage {
            EmailUsage::AsUsername => Self::AsUsername,
            EmailUsage::Unique { login_with_email } => Self::Unique { login_with_email },
            EmailUsage::Shared => Self::Shared,
        }
    }
}

impl From<EmailUsageRepresentation> for EmailUsage {
    fn from(usage: EmailUsageRepresentation) -> Self {
        match usage {
            EmailUsageRepresentation::AsUsername => Self::AsUsername,
            EmailUsageRepresentation::Unique { login_with_email } => {
                Self::Unique { login_with_email }
            }
            EmailUsageRepresentation::Shared => Self::Shared,
        }
    }
}

impl SettingsGroup for LoginSettingsRepresentation {
    const SEGMENT: &'static str = settings::LOGIN;

    fn read(realm: &Realm) -> Self {
        let login = &realm.login;
        Self {
            user_registration: login.user_registration,
            verify_email: login.verify_email,
            reset_password: login.reset_password,
            edit_username: login.edit_username,
            email: login.email.into(),
        }
    }

    fn apply(self, realm: Realm) -> Result<Realm, FieldErrors> {
        Ok(Realm {
            login: LoginSettings {
                user_registration: self.user_registration,
                verify_email: self.verify_email,
                reset_password: self.reset_password,
                edit_username: self.edit_username,
                email: self.email.into(),
            },
            ..realm
        })
    }
}
