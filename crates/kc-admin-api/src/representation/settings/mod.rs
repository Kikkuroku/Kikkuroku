//! Realm setting groups, each read and replaced as a whole.

mod acr;
mod brute_force;
mod events;
mod login;
mod otp;
mod password;
mod sessions;
mod tokens;
mod user_profile;

use kc_model::Realm;
use serde::Serialize;
use serde::de::DeserializeOwned;

pub use self::acr::AcrLevelsRepresentation;
pub use self::brute_force::{
    BackoffRepresentation, BruteForcePolicyRepresentation, BruteForceRepresentation,
    LockoutRepresentation,
};
pub use self::events::{
    AdminEventStorageRepresentation, EventSettingsRepresentation, LoginEventStorageRepresentation,
};
pub use self::login::{EmailUsageRepresentation, LoginSettingsRepresentation};
pub use self::otp::{OtpAlgorithmRepresentation, OtpKindRepresentation, OtpPolicyRepresentation};
pub use self::password::PasswordPolicyRepresentation;
pub use self::sessions::{
    ClientSessionLimitsRepresentation, OfflineSessionLimitsRepresentation,
    SessionLimitsRepresentation, SessionSettingsRepresentation,
};
pub use self::tokens::{
    ActionTokensRepresentation, RefreshTokensRepresentation, TokenSettingsRepresentation,
};
pub use self::user_profile::{
    AttributeGroupRepresentation, AttributeRepresentation, PermissionsRepresentation,
    ProfileRoleRepresentation, RequirementRepresentation, UnmanagedAttributesRepresentation,
    UserProfileRepresentation, ValidationRepresentation,
};
use crate::error::FieldErrors;

/// A group of realm settings with its own endpoint below `settings/`.
pub trait SettingsGroup: Serialize + DeserializeOwned + Send + 'static {
    /// The group's path segment.
    const SEGMENT: &'static str;

    fn read(realm: &Realm) -> Self;

    /// The realm with this group replaced.
    fn apply(self, realm: Realm) -> Result<Realm, FieldErrors>;
}
