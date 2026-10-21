use serde::{Deserialize, Serialize};

use crate::StringMap;
use crate::context::{RealmContext, impl_realm_scoped};
use crate::ids::{
    AuthenticationFlowId, IdentityProviderId, IdentityProviderMapperId, RealmId, TenantId,
};
use crate::names::{Alias, ProviderId};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityProvider {
    pub id: IdentityProviderId,
    pub tenant_id: TenantId,
    pub realm_id: RealmId,
    /// Unique within the realm. Mappers and federated identities refer to the provider by
    /// alias, so it cannot be renamed while they exist.
    pub alias: Alias,
    pub display_name: Option<String>,
    pub provider: ProviderId,
    pub enabled: bool,
    pub trust_email: bool,
    pub store_token: bool,
    pub visibility: LoginVisibility,
    pub sync_mode: SyncMode,
    pub first_broker_login_flow: Option<AuthenticationFlowId>,
    pub post_broker_login_flow: Option<AuthenticationFlowId>,
    pub config: StringMap,
}

impl IdentityProvider {
    #[must_use]
    pub fn new(
        id: IdentityProviderId,
        realm: RealmContext,
        alias: Alias,
        provider: ProviderId,
    ) -> Self {
        Self {
            id,
            tenant_id: realm.tenant_id(),
            realm_id: realm.realm_id(),
            alias,
            display_name: None,
            provider,
            enabled: true,
            trust_email: false,
            store_token: false,
            visibility: LoginVisibility::default(),
            sync_mode: SyncMode::default(),
            first_broker_login_flow: None,
            post_broker_login_flow: None,
            config: StringMap::new(),
        }
    }
}

impl_realm_scoped!(IdentityProvider => IdentityProvider);

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LoginVisibility {
    #[default]
    Shown,
    /// Not listed on the login page; still usable with an IdP hint.
    Hidden,
    /// Only for linking an existing account, never for logging in.
    LinkOnly,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SyncMode {
    /// User data is imported on first login only.
    #[default]
    Import,
    /// User data is overwritten on every login.
    Force,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityProviderMapper {
    pub id: IdentityProviderMapperId,
    pub tenant_id: TenantId,
    pub realm_id: RealmId,
    pub identity_provider: Alias,
    pub name: String,
    pub mapper: ProviderId,
    /// `None`: the provider's sync mode.
    pub sync_mode: Option<SyncMode>,
    pub config: StringMap,
}

impl IdentityProviderMapper {
    #[must_use]
    pub fn new(
        id: IdentityProviderMapperId,
        realm: RealmContext,
        identity_provider: Alias,
        name: impl Into<String>,
        mapper: ProviderId,
    ) -> Self {
        Self {
            id,
            tenant_id: realm.tenant_id(),
            realm_id: realm.realm_id(),
            identity_provider,
            name: name.into(),
            mapper,
            sync_mode: None,
            config: StringMap::new(),
        }
    }
}

impl_realm_scoped!(IdentityProviderMapper => IdentityProviderMapper);
