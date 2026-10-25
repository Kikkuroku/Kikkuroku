use kc_model::realm::ProfileRole;
use kc_model::{RealmContext, Timestamp, User, UserId};

/// Where a profile is managed; decides which attributes are visible, editable and required.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProfileContext {
    /// A user registers.
    Registration,
    /// A user completes or updates their profile during a login (`update-profile`).
    UpdateProfile,
    /// A user manages their profile through the account API.
    Account,
    /// An administrator manages a user.
    Admin,
    /// A user reviews the profile brought by an identity provider before their account is
    /// created.
    IdentityProviderFirstLogin,
    /// A user changes their e-mail address (`update-email`); no other attribute is shown or
    /// changes.
    UpdateEmail,
}

impl ProfileContext {
    /// The role whose permissions apply.
    pub const fn role(self) -> ProfileRole {
        if self.is_admin() {
            ProfileRole::Admin
        } else {
            ProfileRole::User
        }
    }

    pub const fn is_admin(self) -> bool {
        matches!(self, Self::Admin)
    }

    /// Whether changing the e-mail address marks it unverified.
    pub const fn resets_email_verification(self) -> bool {
        matches!(
            self,
            Self::UpdateProfile | Self::Account | Self::UpdateEmail
        )
    }

    /// Whether a localized realm offers the `locale` attribute here.
    pub(crate) const fn offers_locale(self) -> bool {
        matches!(self, Self::Registration | Self::Account | Self::Admin)
    }
}

/// The user a profile belongs to.
#[derive(Debug, Clone, Copy)]
pub enum ProfileTarget<'a> {
    /// A user that does not exist yet.
    New(NewUser),
    Existing(&'a User),
}

impl<'a> ProfileTarget<'a> {
    pub const fn is_new(self) -> bool {
        matches!(self, Self::New(_))
    }

    pub const fn existing(self) -> Option<&'a User> {
        match self {
            Self::New(_) => None,
            Self::Existing(user) => Some(user),
        }
    }

    pub(crate) fn is_service_account(self) -> bool {
        self.existing().is_some_and(User::is_service_account)
    }
}

/// Identity of a user created from a profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NewUser {
    pub id: UserId,
    pub realm: RealmContext,
    pub created_at: Timestamp,
}
