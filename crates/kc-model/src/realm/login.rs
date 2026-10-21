use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[expect(clippy::struct_excessive_bools, reason = "independent feature toggles")]
pub struct LoginSettings {
    pub user_registration: bool,
    pub verify_email: bool,
    pub reset_password: bool,
    pub edit_username: bool,
    pub email: EmailUsage,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EmailUsage {
    /// The e-mail *is* the username.
    AsUsername,
    /// E-mails are unique per realm.
    Unique { login_with_email: bool },
    /// Several users may share an e-mail; it cannot be used to log in.
    Shared,
}

impl EmailUsage {
    pub const fn allows_login_with_email(self) -> bool {
        matches!(
            self,
            Self::AsUsername
                | Self::Unique {
                    login_with_email: true
                }
        )
    }

    pub const fn requires_unique_email(self) -> bool {
        !matches!(self, Self::Shared)
    }
}

impl Default for EmailUsage {
    fn default() -> Self {
        Self::Unique {
            login_with_email: true,
        }
    }
}
