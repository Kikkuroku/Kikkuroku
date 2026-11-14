mod account;
mod admin;
mod brute_force;
mod client_policies;
mod email;
mod events;
mod flows;
mod groups;
mod headers;
mod localization;
mod login;
mod oauth;
mod otp;
mod password;
mod registration;
mod sessions;
mod theme;
mod tokens;
mod user_profile;
mod webauthn;

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

pub use self::account::AccountSettings;
pub use self::admin::{AdminSettings, StepUpPolicy};
pub use self::brute_force::{Backoff, BruteForcePolicy, BruteForceProtection, Lockout};
pub use self::client_policies::{
    AccessType, ClientAuthMethod, ClientPolicies, ClientPolicy, ClientProfile, Condition, Executor,
    PolicyState, UpdaterContext, built_in_profiles,
};
pub use self::email::{SmtpAuth, SmtpEncryption, SmtpSettings, SmtpTokenGrant};
pub use self::events::{AdminEventStorage, EventSettings, LoginEventStorage};
pub use self::flows::FlowBindings;
pub use self::groups::SubgroupAttributes;
pub use self::headers::SecurityHeaders;
pub use self::localization::Localization;
pub use self::login::{EmailUsage, LoginSettings};
pub use self::oauth::{CibaDeliveryMode, CibaPolicy, DeviceGrantPolicy, OAuthPolicies, ParPolicy};
pub use self::otp::{OtpAlgorithm, OtpDigits, OtpKind, OtpPolicy};
pub use self::password::PasswordPolicy;
pub use self::registration::{
    AllowedScopes, HostCheck, RegistrationPolicies, RegistrationPolicy, TrustedHost, TrustedHosts,
};
pub use self::sessions::{
    ClientSessionLimits, OfflineSessionLimits, RememberMe, SessionLimits, SessionSettings,
};
pub use self::theme::{ImageSlots, Layout, SeedColor, ThemeSettings};
pub use self::tokens::{
    ActionTokenLifespans, RefreshTokenPolicy, SignatureAlgorithm, TokenSettings,
};
pub use self::user_profile::{
    AttributeDefinition, AttributeGroup, AttributePermissions, AttributeRequirement, FiniteF64,
    InputHints, InputKind, ProfileRole, UnmanagedAttributes, UserProfileConfig, Validation,
};
pub use self::webauthn::{
    AttestationConveyance, AuthenticatorAttachment, CoseAlgorithm, SignCountRegression,
    WebAuthnPolicy, WebAuthnRequirement,
};
use crate::acr::AcrLevels;
use crate::client_scope::ScopeBinding;
use crate::context::{EntityKind, RealmContext, RealmScoped, TenantContext, TenantScoped};
use crate::ids::{ClientScopeId, GroupId, RealmId, RoleId, TenantId};
use crate::names::RealmName;
use crate::secret::Secret;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Realm {
    pub id: RealmId,
    pub tenant_id: TenantId,
    pub name: RealmName,
    pub display_name: Option<String>,
    pub enabled: bool,
    pub tls: TlsRequirement,
    pub login: LoginSettings,
    pub sessions: SessionSettings,
    pub tokens: TokenSettings,
    pub credentials: CredentialPolicies,
    pub brute_force: BruteForceProtection,
    pub oauth: OAuthPolicies,
    pub email: Option<SmtpSettings>,
    pub localization: Option<Localization>,
    pub events: EventSettings,
    pub headers: SecurityHeaders,
    pub flows: FlowBindings,
    pub defaults: RealmDefaults,
    pub user_profile: UserProfileConfig,
    /// The `acr` values of the realm's levels of authentication; clients may map their own.
    pub acr_levels: AcrLevels,
    pub organizations_enabled: bool,
    pub subgroup_attributes: SubgroupAttributes,
    pub account: AccountSettings,
    #[serde(default)]
    pub admin: AdminSettings,
    /// What dynamic client registration allows.
    #[serde(default)]
    pub client_registration: RegistrationPolicies,
    #[serde(default)]
    pub client_policies: ClientPolicies,
    #[serde(default)]
    pub theme: ThemeSettings,
    /// The key of the realm's pairwise identifiers of users, such as SAML persistent name
    /// IDs; the realm gets one when it is created.
    #[serde(default)]
    pub identifier_secret: Option<Secret>,
}

impl Realm {
    /// A realm with default settings. Built-in roles, client scopes and flows are created by
    /// the realm bootstrap (`kc-core`), not here.
    #[must_use]
    pub fn new(id: RealmId, tenant: TenantContext, name: RealmName) -> Self {
        Self {
            id,
            tenant_id: tenant.tenant_id(),
            name,
            display_name: None,
            enabled: true,
            tls: TlsRequirement::default(),
            login: LoginSettings::default(),
            sessions: SessionSettings::default(),
            tokens: TokenSettings::default(),
            credentials: CredentialPolicies::default(),
            brute_force: BruteForceProtection::default(),
            oauth: OAuthPolicies::default(),
            email: None,
            localization: None,
            events: EventSettings::default(),
            headers: SecurityHeaders::default(),
            flows: FlowBindings::default(),
            defaults: RealmDefaults::default(),
            user_profile: UserProfileConfig::default(),
            acr_levels: AcrLevels::default(),
            organizations_enabled: false,
            subgroup_attributes: SubgroupAttributes::default(),
            account: AccountSettings::default(),
            admin: AdminSettings::default(),
            client_registration: RegistrationPolicies::default(),
            client_policies: ClientPolicies::default(),
            theme: ThemeSettings::default(),
            identifier_secret: None,
        }
    }

    #[must_use]
    pub fn with_identifier_secret(self, secret: Secret) -> Self {
        Self {
            identifier_secret: Some(secret),
            ..self
        }
    }

    #[must_use]
    pub fn with_display_name(self, display_name: impl Into<String>) -> Self {
        Self {
            display_name: Some(display_name.into()),
            ..self
        }
    }

    #[must_use]
    pub const fn context(&self) -> RealmContext {
        TenantContext::new(self.tenant_id).realm(self.id)
    }
}

impl TenantScoped for Realm {
    const KIND: EntityKind = EntityKind::Realm;

    fn tenant_id(&self) -> TenantId {
        self.tenant_id
    }
}

impl RealmScoped for Realm {
    fn realm_id(&self) -> RealmId {
        self.id
    }
}

/// Which requests to the realm must arrive over TLS, as trusted proxies forward their scheme;
/// the others are refused.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TlsRequirement {
    All,
    /// TLS except for loopback and private-network clients (development, internal proxies).
    #[default]
    External,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CredentialPolicies {
    pub password: PasswordPolicy,
    pub otp: OtpPolicy,
    /// WebAuthn as a second factor.
    pub webauthn: WebAuthnPolicy,
    /// WebAuthn as a first factor (passkeys).
    pub passwordless: WebAuthnPolicy,
    /// Offer passkeys (conditional UI) on the username form.
    pub passkeys_enabled: bool,
}

impl Default for CredentialPolicies {
    fn default() -> Self {
        Self {
            password: PasswordPolicy {
                not_common: true,
                ..PasswordPolicy::default()
            },
            otp: OtpPolicy::default(),
            webauthn: WebAuthnPolicy::default(),
            passwordless: WebAuthnPolicy::passwordless(),
            passkeys_enabled: false,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RealmDefaults {
    /// Composite role granted to every user (`default-roles-<realm>`).
    pub role_id: Option<RoleId>,
    pub group_ids: BTreeSet<GroupId>,
    pub client_scopes: BTreeMap<ClientScopeId, ScopeBinding>,
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    fn realm() -> Realm {
        Realm::new(
            RealmId::generate(),
            TenantContext::new(TenantId::generate()),
            RealmName::parse("main").unwrap(),
        )
    }

    #[test]
    fn new_realm_has_secure_defaults() {
        let realm = realm();
        assert_eq!(realm.tls, TlsRequirement::External);
        assert_eq!(realm.sessions.sso.idle, Duration::from_secs(30 * 60));
        assert_eq!(
            realm.tokens.access_token_lifespan,
            Duration::from_secs(5 * 60)
        );
        assert_eq!(
            realm.tokens.authorization_code_lifespan,
            Duration::from_secs(60)
        );
        assert_eq!(realm.brute_force, BruteForceProtection::Disabled);
        assert!(realm.credentials.password.not_common);
        assert_eq!(
            realm.login.email,
            EmailUsage::Unique {
                login_with_email: true
            }
        );
        assert_eq!(
            realm.credentials.passwordless.resident_key,
            Some(WebAuthnRequirement::Required)
        );
    }

    #[test]
    fn context_matches_ids() {
        let realm = realm();
        assert_eq!(realm.context().realm_id(), realm.id);
        assert_eq!(realm.realm_context(), realm.context());
        assert_eq!(realm.context().tenant_id(), realm.tenant_id);
    }

    #[test]
    fn serde_round_trip() {
        let realm = Realm {
            sessions: SessionSettings {
                remember_me: RememberMe::Enabled(SessionLimits::default()),
                ..SessionSettings::default()
            },
            ..realm()
        };
        let json = serde_json::to_string(&realm).unwrap();
        assert_eq!(serde_json::from_str::<Realm>(&json).unwrap(), realm);
    }
}
