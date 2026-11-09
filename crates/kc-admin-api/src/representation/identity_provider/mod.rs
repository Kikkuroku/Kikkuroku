mod authentication;
mod config;
mod kept_secrets;
mod oauth2;
mod oidc;

use kc_broker::{PresetClient, PresetError, Presets};
use kc_model::validation::{FieldPath, Refused, Validated};
use kc_model::{
    AdminRoleMapping, Alias, AuthenticationFlowId, CustomProvider, IdentityProvider,
    IdentityProviderConfig, IdentityProviderId, Invalid, LoginVisibility,
    ProviderClientAuthentication, RealmContext, SyncMode,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::yes;
use crate::vocabulary::field;

pub use self::authentication::ProviderAuthenticationRepresentation;
pub use self::config::ProviderConfigRepresentation;
use self::kept_secrets::{client_authentication, destination};
pub use self::oidc::{EndpointsRepresentation, OidcProviderRepresentation};

/// An external identity provider users sign in with or link their accounts to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct IdentityProviderRepresentation {
    /// Read-only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<IdentityProviderId>,
    /// Part of the broker URLs; cannot change while mappers or linked accounts refer to it.
    pub alias: Alias,
    #[serde(default)]
    pub display_name: Option<String>,
    #[serde(default = "yes")]
    pub enabled: bool,
    /// E-mail addresses the provider marks as verified are taken as verified.
    #[serde(default)]
    pub trust_email: bool,
    #[serde(default)]
    pub store_token: bool,
    #[serde(default)]
    pub visibility: LoginVisibility,
    #[serde(default)]
    pub sync_mode: SyncMode,
    /// Whether the provider's mappers may grant the realm's admin roles.
    #[serde(default)]
    pub admin_roles: AdminRoleMapping,
    #[serde(default)]
    pub first_broker_login_flow: Option<AuthenticationFlowId>,
    #[serde(default)]
    pub post_broker_login_flow: Option<AuthenticationFlowId>,
    pub config: ProviderConfigRepresentation,
}

impl IdentityProviderRepresentation {
    /// A new provider `id` of `realm`; a preset configuration is made by `presets`.
    pub fn create(
        self,
        id: IdentityProviderId,
        realm: RealmContext,
        presets: &Presets,
    ) -> Validated<IdentityProvider> {
        let alias = self.alias.clone();
        self.built(None, presets, |config| {
            IdentityProvider::new(id, realm, alias, config)
        })
    }

    /// `base` with this representation applied; a secret method without a secret keeps the
    /// secret `base` holds while the provider stays where it was (its issuer and endpoints), so
    /// a kept secret goes nowhere else. Whether the flows exist is left to the caller.
    pub fn apply(self, base: IdentityProvider, presets: &Presets) -> Validated<IdentityProvider> {
        let current = base.config.client_authentication().cloned();
        let before = destination(&base.config);
        let kept = self
            .clone()
            .built(current.as_ref(), presets, |_| base.clone())?;
        if destination(&kept.config) == before {
            Ok(kept)
        } else {
            self.built(None, presets, |_| base)
        }
    }

    fn built(
        self,
        current: Option<&ProviderClientAuthentication>,
        presets: &Presets,
        base: impl FnOnce(IdentityProviderConfig) -> IdentityProvider,
    ) -> Validated<IdentityProvider> {
        let at = FieldPath::member(field::CONFIG);
        let config = match self.config {
            ProviderConfigRepresentation::Oidc(oidc) => oidc
                .settings(current, &at)
                .map(IdentityProviderConfig::from)?,
            ProviderConfigRepresentation::OAuth2(oauth2) => oauth2
                .settings(current, &at)
                .map(IdentityProviderConfig::from)?,
            ProviderConfigRepresentation::Preset {
                preset,
                client_id,
                client_authentication: given,
                parameters,
            } => {
                let authentication =
                    client_authentication(given, current, &at).map_err(|refused| vec![refused])?;
                let client = PresetClient {
                    client_id,
                    authentication,
                };
                presets
                    .configure(&preset, client, &parameters)
                    .map_err(|error| vec![preset_refusal(&at, error)])?
            }
            ProviderConfigRepresentation::Saml(saml) => saml
                .settings(&at)
                .map(|config| IdentityProviderConfig::Saml(Box::new(config)))?,
            ProviderConfigRepresentation::Custom { provider, config } => {
                IdentityProviderConfig::Custom(CustomProvider { provider, config })
            }
        };
        Ok(IdentityProvider {
            alias: self.alias,
            display_name: self.display_name,
            enabled: self.enabled,
            trust_email: self.trust_email,
            store_token: self.store_token,
            visibility: self.visibility,
            sync_mode: self.sync_mode,
            admin_roles: self.admin_roles,
            first_broker_login_flow: self.first_broker_login_flow,
            post_broker_login_flow: self.post_broker_login_flow,
            config: config.clone(),
            ..base(config)
        })
    }
}

impl From<&IdentityProvider> for IdentityProviderRepresentation {
    fn from(provider: &IdentityProvider) -> Self {
        Self {
            id: Some(provider.id),
            alias: provider.alias.clone(),
            display_name: provider.display_name.clone(),
            enabled: provider.enabled,
            trust_email: provider.trust_email,
            store_token: provider.store_token,
            visibility: provider.visibility,
            sync_mode: provider.sync_mode,
            admin_roles: provider.admin_roles,
            first_broker_login_flow: provider.first_broker_login_flow,
            post_broker_login_flow: provider.post_broker_login_flow,
            config: ProviderConfigRepresentation::from(&provider.config),
        }
    }
}

/// Where and why a preset refused to configure the provider at `at`.
fn preset_refusal(at: &FieldPath, error: PresetError) -> Refused {
    let parameter = |name: &str| at.at(field::PARAMETERS).at(name);
    match error {
        PresetError::UnknownParameter(name) => Refused::new(parameter(&name), Invalid::Unsupported),
        PresetError::MissingParameter(name) => Refused::new(parameter(name), Invalid::Required),
        PresetError::InvalidParameter { name, allowed } => {
            Refused::new(parameter(name), Invalid::Characters { allowed })
        }
        _ => Refused::new(at.at(field::PRESET), Invalid::Unsupported),
    }
}
