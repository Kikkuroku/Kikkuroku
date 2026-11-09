mod assertion;
mod config;
mod mapper;
mod saml;
mod source;
mod template;

use serde::{Deserialize, Serialize};

pub use self::assertion::{
    AssertionGrantSettings, AssertionGrants, AssertionReplay, AssertionTokenExpiry, AssertionTrust,
    DEFAULT_ASSERTION_LIFETIME,
};
pub use self::config::{
    CustomProvider, IdentityProviderConfig, OAuth2Endpoints, OAuth2ProviderConfig, OidcEndpoints,
    OidcProviderConfig, ProviderClientAuthentication, ProviderEndpoints, ProviderLogout,
    ProviderPrompt, ProviderResponseMode, TokenParameters, UserClaims,
};
pub use self::mapper::{
    ClaimCondition, IdentityProviderMapper, IdpClaimToAttribute, IdpClaimToRole, IdpClaimsToGroup,
    IdpHardcodedAttribute, IdpHardcodedGroup, IdpHardcodedRole, IdpHardcodedSessionNote,
    IdpMapping, IdpUsernameTemplate, ValueMatching,
};
pub use self::saml::{
    ProviderSignatures, SamlPrincipal, SamlProviderConfig, SamlService, SignedRequests,
};
pub use self::template::{TemplatePart, Transformation, UsernameTemplate};
use crate::context::{RealmContext, impl_realm_scoped};
use crate::ids::{AuthenticationFlowId, IdentityProviderId, RealmId, TenantId};
use crate::names::Alias;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityProvider {
    pub id: IdentityProviderId,
    pub tenant_id: TenantId,
    pub realm_id: RealmId,
    /// Unique within the realm. Mappers and federated identities refer to the provider by
    /// alias, so it cannot be renamed while they exist.
    pub alias: Alias,
    pub display_name: Option<String>,
    pub enabled: bool,
    /// E-mail addresses the provider marks as verified are taken as verified.
    pub trust_email: bool,
    pub store_token: bool,
    pub visibility: LoginVisibility,
    pub sync_mode: SyncMode,
    #[serde(default)]
    pub admin_roles: AdminRoleMapping,
    pub first_broker_login_flow: Option<AuthenticationFlowId>,
    pub post_broker_login_flow: Option<AuthenticationFlowId>,
    pub config: IdentityProviderConfig,
}

impl IdentityProvider {
    #[must_use]
    pub fn new(
        id: IdentityProviderId,
        realm: RealmContext,
        alias: Alias,
        config: IdentityProviderConfig,
    ) -> Self {
        Self {
            id,
            tenant_id: realm.tenant_id(),
            realm_id: realm.realm_id(),
            alias,
            display_name: None,
            enabled: true,
            trust_email: false,
            store_token: false,
            visibility: LoginVisibility::default(),
            sync_mode: SyncMode::default(),
            admin_roles: AdminRoleMapping::default(),
            first_broker_login_flow: None,
            post_broker_login_flow: None,
            config,
        }
    }

    /// Whether users can sign in with it, as opposed to only linking accounts.
    pub const fn allows_login(&self) -> bool {
        self.enabled && !matches!(self.visibility, LoginVisibility::LinkOnly)
    }

    /// What its assertions are checked against, when it is an enabled OpenID Connect provider
    /// that accepts them.
    pub fn assertion_trust(&self) -> Option<AssertionTrust<'_>> {
        self.config
            .oidc()
            .filter(|_| self.enabled)
            .and_then(|oidc| {
                oidc.assertion_grants
                    .accepted()
                    .map(|settings| AssertionTrust {
                        issuer: &oidc.issuer,
                        clock_skew: oidc.clock_skew,
                        settings,
                    })
            })
    }
}

impl_realm_scoped!(IdentityProvider => IdentityProvider);

#[cfg_attr(feature = "openapi", derive(schemars::JsonSchema))]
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

#[cfg_attr(feature = "openapi", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SyncMode {
    /// User data is imported on first login only.
    #[default]
    Import,
    /// User data is overwritten on every login.
    Force,
}

/// Whether a provider's mappers may grant the realm's admin roles: the roles of its
/// `realm-management` client and composites that include one.
#[cfg_attr(feature = "openapi", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdminRoleMapping {
    /// Mappers granting admin roles are skipped.
    #[default]
    Refused,
    Allowed,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::context::TenantContext;
    use crate::realm::SignatureAlgorithm;

    fn provider(visibility: LoginVisibility) -> IdentityProvider {
        IdentityProvider {
            visibility,
            ..IdentityProvider::new(
                IdentityProviderId::generate(),
                TenantContext::new(TenantId::generate()).realm(RealmId::generate()),
                "corp".parse().unwrap(),
                OidcProviderConfig::new(
                    "https://idp.example",
                    "realm".parse().unwrap(),
                    ProviderClientAuthentication::PrivateKeyJwt {
                        algorithm: SignatureAlgorithm::Rs256,
                    },
                )
                .into(),
            )
        }
    }

    #[test]
    fn token_parameters_may_not_take_the_requests_own_names() {
        let parameters = |name: &str| {
            TokenParameters::parse(crate::StringMap::from([(name.to_owned(), "x".to_owned())]))
        };
        assert!(parameters("audience").is_ok());
        assert!(parameters("resource").is_ok());
        for reserved in crate::vocabulary::token_request::RESERVED {
            let refused = parameters(reserved).unwrap_err();
            assert_eq!(refused.reason(), &crate::Invalid::Reserved, "{reserved}");
        }
        assert!(parameters("").is_err());
    }

    #[test]
    fn configuration_serializes_with_type_tags() {
        let provider = provider(LoginVisibility::Shown);
        let json = serde_json::to_value(&provider).unwrap();
        assert_eq!(json["config"]["type"], "oidc");
        assert_eq!(json["config"]["endpoints"], "discovered");
        assert_eq!(
            json["config"]["client_authentication"]["method"],
            "private_key_jwt"
        );
        assert_eq!(
            serde_json::from_value::<IdentityProvider>(json).unwrap(),
            provider
        );
    }

    #[test]
    fn only_enabled_providers_accepting_assertions_are_trusted() {
        let provider = provider(LoginVisibility::Hidden);
        assert_eq!(provider.assertion_trust(), None);
        let settings = AssertionGrantSettings::default();
        let accepting = IdentityProvider {
            config: OidcProviderConfig {
                assertion_grants: AssertionGrants::Accepted(settings),
                ..provider.config.oidc().unwrap().clone()
            }
            .into(),
            ..provider
        };
        let trust = accepting.assertion_trust().unwrap();
        assert_eq!(trust.issuer, accepting.config.oidc().unwrap().issuer);
        assert_eq!(trust.settings, &settings);
        let disabled = IdentityProvider {
            enabled: false,
            ..accepting
        };
        assert_eq!(disabled.assertion_trust(), None);
    }

    #[test]
    fn new_providers_trust_no_e_mail_and_keep_no_tokens() {
        let provider = provider(LoginVisibility::Shown);
        assert!(!provider.trust_email);
        assert!(!provider.store_token);
        assert_eq!(provider.assertion_trust(), None);
    }

    #[test]
    fn link_only_providers_do_not_sign_users_in() {
        assert!(provider(LoginVisibility::Hidden).allows_login());
        assert!(!provider(LoginVisibility::LinkOnly).allows_login());
        let disabled = IdentityProvider {
            enabled: false,
            ..provider(LoginVisibility::Shown)
        };
        assert!(!disabled.allows_login());
    }
}
