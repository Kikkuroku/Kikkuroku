use super::config::IdentityProviderConfig;

impl IdentityProviderConfig {
    /// Whether `other` decides whom it signs in as `self` does: the same issuer and endpoints
    /// (OpenID Connect), endpoints and claims naming the user (OAuth 2.0), entity, service,
    /// certificates, signatures and principal (SAML), or settings (a custom connector). How
    /// the realm authenticates to it, and what it asks for, do not count.
    #[must_use]
    pub fn same_source(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Oidc(one), Self::Oidc(other)) => {
                one.issuer == other.issuer && one.endpoints == other.endpoints
            }
            (Self::OAuth2(one), Self::OAuth2(other)) => {
                one.endpoints == other.endpoints && one.claims == other.claims
            }
            (Self::Saml(one), Self::Saml(other)) => {
                one.entity_id == other.entity_id
                    && one.single_sign_on == other.single_sign_on
                    && one.certificates == other.certificates
                    && one.signatures == other.signatures
                    && one.principal == other.principal
            }
            (Self::Custom(one), Self::Custom(other)) => one == other,
            _ => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use crate::identity_provider::config::{
        CustomProvider, OidcProviderConfig, ProviderClientAuthentication,
    };
    use crate::{IdentityProviderConfig, Secret, StringMap};

    fn oidc(issuer: &str, secret: &str) -> OidcProviderConfig {
        OidcProviderConfig::new(
            issuer,
            "realm".parse().unwrap(),
            ProviderClientAuthentication::ClientSecretPost {
                secret: Secret::new(secret),
            },
        )
    }

    #[test]
    fn sources_are_where_answers_come_from_not_how_the_realm_asks() {
        let corp = IdentityProviderConfig::from(oidc("https://idp.example", "secret"));
        let rotated = oidc("https://idp.example", "rotated");
        let asking_less = OidcProviderConfig {
            scopes: BTreeSet::default(),
            pkce: false,
            ..rotated.clone()
        };
        assert!(corp.same_source(&rotated.into()));
        assert!(corp.same_source(&asking_less.into()));
        let elsewhere = oidc("https://attacker.example", "secret");
        assert!(!corp.same_source(&elsewhere.into()));
        let custom = IdentityProviderConfig::Custom(CustomProvider {
            provider: "corp-sso".parse().unwrap(),
            config: StringMap::new(),
        });
        assert!(!corp.same_source(&custom));
        assert!(custom.same_source(&custom.clone()));
    }
}
