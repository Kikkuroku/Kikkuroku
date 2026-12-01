//! Realm setting groups, each read and replaced as a whole.

mod account;
mod acr;
mod admin;
mod brute_force;
mod client_policies;
mod defaults;
mod email;
mod events;
mod headers;
mod locales;
mod login;
mod oauth;
mod otp;
mod password;
mod registration;
mod sessions;
pub(crate) mod theme;
mod tokens;
mod user_profile;
mod webauthn;

use std::future::Future;

use kc_model::validation::Validated;
use kc_model::{Realm, RealmContext, Timestamp};
use kc_storage::TenantTransaction;
use serde::Serialize;
use serde::de::DeserializeOwned;

pub use self::account::AccountSettingsRepresentation;
pub use self::acr::AcrLevelsRepresentation;
pub use self::admin::{AdminSettingsRepresentation, StepUpRepresentation};
pub use self::brute_force::{
    BackoffRepresentation, BruteForcePolicyRepresentation, BruteForceRepresentation,
    LockoutRepresentation,
};
pub use self::client_policies::ClientPoliciesRepresentation;
pub use self::defaults::{DefaultClientScopesRepresentation, DefaultGroupsRepresentation};
pub use self::email::{EmailSettingsRepresentation, SmtpAuthRepresentation, SmtpRepresentation};
pub use self::events::{
    AdminEventStorageRepresentation, EventSettingsRepresentation, LoginEventStorageRepresentation,
};
pub use self::headers::SecurityHeadersRepresentation;
pub use self::locales::LocaleSettingsRepresentation;
pub use self::login::{EmailUsageRepresentation, LoginSettingsRepresentation};
pub use self::oauth::{
    CibaPolicyRepresentation, DeviceGrantPolicyRepresentation, OAuthPoliciesRepresentation,
    ParPolicyRepresentation,
};
pub use self::otp::{OtpAlgorithmRepresentation, OtpKindRepresentation, OtpPolicyRepresentation};
pub use self::password::PasswordPolicyRepresentation;
pub use self::registration::{ClientRegistrationRepresentation, RegistrationPolicyRepresentation};
pub use self::sessions::{
    ClientSessionLimitsRepresentation, OfflineSessionLimitsRepresentation,
    SessionLimitsRepresentation, SessionSettingsRepresentation,
};
pub use self::theme::{LayoutRepresentation, ThemeSettingsRepresentation};
pub use self::tokens::{
    ActionTokensRepresentation, RefreshTokensRepresentation, TokenSettingsRepresentation,
};
pub use self::user_profile::{
    AttributeGroupRepresentation, AttributeRepresentation, PermissionsRepresentation,
    ProfileRoleRepresentation, RequirementRepresentation, UnmanagedAttributesRepresentation,
    UserProfileRepresentation, ValidationRepresentation,
};
pub use self::webauthn::{WebAuthnPolicyRepresentation, WebAuthnSettingsRepresentation};
use crate::auth::AdminActor;
use crate::error::AdminError;
use crate::usage::ComponentUse;

/// A group of realm settings with its own endpoint below `settings/`.
pub trait SettingsGroup: Serialize + DeserializeOwned + Send + 'static {
    /// The group's path segment.
    const SEGMENT: &'static str;

    fn read(realm: &Realm) -> Self;

    /// The realm with this group replaced.
    fn apply(self, realm: Realm) -> Validated<Realm>;

    /// Refuses references to entities the realm does not hold, as field errors, and what
    /// `actor` may not set at `now`; most groups refer to nothing.
    fn verify(
        &self,
        tx: &dyn TenantTransaction,
        realm: RealmContext,
        actor: &AdminActor,
        now: Timestamp,
    ) -> impl Future<Output = Result<(), AdminError>> + Send {
        let _ = (tx, realm, actor, now);
        std::future::ready(Ok(()))
    }

    /// The providers the group names for a use, which a realm's components may be.
    fn component_uses(&self) -> Vec<ComponentUse<'_>> {
        Vec::new()
    }
}
