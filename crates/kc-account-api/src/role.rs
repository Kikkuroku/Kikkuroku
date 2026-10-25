use kc_model::vocabulary::account::role;

/// The roles of the `account` client that let users act on their own account.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum AccountRole {
    /// Read the profile, credentials, sessions and applications.
    ViewProfile,
    /// Change them as well; covers [`AccountRole::ViewProfile`].
    ManageAccount,
    /// Delete the account.
    DeleteAccount,
}

impl AccountRole {
    pub const ALL: [Self; 3] = [Self::ViewProfile, Self::ManageAccount, Self::DeleteAccount];

    /// The role's name in the `account` client.
    pub const fn name(self) -> &'static str {
        match self {
            Self::ViewProfile => role::VIEW_PROFILE,
            Self::ManageAccount => role::MANAGE_ACCOUNT,
            Self::DeleteAccount => role::DELETE_ACCOUNT,
        }
    }

    pub fn parse(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|role| role.name() == name)
    }
}
