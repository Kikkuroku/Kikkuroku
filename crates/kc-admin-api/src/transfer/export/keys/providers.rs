use kc_model::{
    AuthenticationFlowId, IdentityProvider, IdentityProviderMapper, ProviderClientAuthentication,
    Secret,
};

use crate::representation::{IdpMappingRepresentation, ProviderConfigRepresentation};
use crate::transfer::document::{
    IdentityProviderDocument, IdpMapperDocument, ProviderAuthenticationDocument,
};
use crate::transfer::export::{DanglingReference, Secrets};
use crate::vocabulary::{document as member, separator};

use super::Keys;

/// How the realm authenticates to an identity provider, with the secret when `secrets` says so.
fn provider_authentication(
    authentication: &ProviderClientAuthentication,
    secrets: Secrets,
) -> ProviderAuthenticationDocument {
    let shown = |secret: &Secret| (secrets == Secrets::Included).then(|| secret.clone());
    match authentication {
        ProviderClientAuthentication::ClientSecretBasic { secret } => {
            ProviderAuthenticationDocument::ClientSecretBasic {
                secret: shown(secret),
            }
        }
        ProviderClientAuthentication::ClientSecretPost { secret } => {
            ProviderAuthenticationDocument::ClientSecretPost {
                secret: shown(secret),
            }
        }
        ProviderClientAuthentication::PrivateKeyJwt { algorithm } => {
            ProviderAuthenticationDocument::PrivateKeyJwt {
                algorithm: *algorithm,
            }
        }
        ProviderClientAuthentication::SignedClientSecret {
            issuer,
            key_id,
            private_key,
        } => ProviderAuthenticationDocument::SignedClientSecret {
            issuer: issuer.clone(),
            key_id: key_id.clone(),
            private_key: shown(private_key),
        },
    }
}

impl Keys {
    pub(in crate::transfer::export) fn identity_provider<'m>(
        &self,
        provider: &IdentityProvider,
        mappers: impl Iterator<Item = &'m IdentityProviderMapper>,
        secrets: Secrets,
    ) -> Result<IdentityProviderDocument, DanglingReference> {
        let at = [member::IDENTITY_PROVIDERS, provider.alias.as_str()].join(separator::PATH);
        let flow = |flow: Option<AuthenticationFlowId>, name: &str| {
            flow.map(|id| {
                self.flows
                    .get(&id)
                    .cloned()
                    .ok_or_else(|| DanglingReference {
                        at: [at.as_str(), name].join(separator::PATH),
                    })
            })
            .transpose()
        };
        let mappers = mappers
            .map(|mapper| {
                let dangling = || DanglingReference {
                    at: [at.as_str(), member::MAPPERS, mapper.name.as_str()].join(separator::PATH),
                };
                IdpMappingRepresentation::from(&mapper.mapping)
                    .resolve(
                        |role| self.roles.get(&role).cloned().ok_or_else(dangling),
                        |group| self.groups.get(&group).cloned().ok_or_else(dangling),
                    )
                    .map(|mapping| {
                        let document = IdpMapperDocument {
                            mapping,
                            sync_mode: mapper.sync_mode,
                        };
                        (mapper.name.clone(), document)
                    })
            })
            .collect::<Result<_, _>>()?;
        Ok(IdentityProviderDocument {
            alias: provider.alias.clone(),
            display_name: provider.display_name.clone(),
            enabled: provider.enabled,
            trust_email: provider.trust_email,
            store_token: provider.store_token,
            visibility: provider.visibility,
            sync_mode: provider.sync_mode,
            admin_roles: provider.admin_roles,
            first_broker_login_flow: flow(
                provider.first_broker_login_flow,
                member::FIRST_BROKER_LOGIN_FLOW,
            )?,
            post_broker_login_flow: flow(
                provider.post_broker_login_flow,
                member::POST_BROKER_LOGIN_FLOW,
            )?,
            config: ProviderConfigRepresentation::of(&provider.config, |authentication| {
                provider_authentication(authentication, secrets)
            }),
            mappers,
        })
    }
}
