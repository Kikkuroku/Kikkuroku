use kc_model::GrantType;

use crate::vocabulary::client_policy as refusal;

use super::PolicyEvent;
use super::executor::{PolicyExecutor, required};

/// Every token is restricted to the resource servers its requests name (RFC 8707).
pub(super) struct ResourceIndicators;

/// Grants whose tokens keep the resources of an earlier request: codes and refresh tokens those
/// of their authorization, permission tickets their resource server.
fn inherits_resources(grant: GrantType) -> bool {
    matches!(
        grant,
        GrantType::AuthorizationCode | GrantType::RefreshToken | GrantType::UmaTicket
    )
}

impl PolicyExecutor for ResourceIndicators {
    fn check(&self, event: &PolicyEvent<'_>) -> Result<(), &'static str> {
        match event {
            PolicyEvent::Authorize { request, .. } | PolicyEvent::PushedRequest { request, .. } => {
                required(
                    request.oidc().is_none_or(|oidc| !oidc.resources.is_empty()),
                    refusal::RESOURCES,
                )
            }
            PolicyEvent::Token {
                grant, resources, ..
            } => required(*resources || inherits_resources(*grant), refusal::RESOURCES),
            PolicyEvent::Configure { .. }
            | PolicyEvent::Logout { .. }
            | PolicyEvent::Revocation { .. } => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use kc_model::{
        AuthorizationRequest, Client, ClientId, OidcRequest, RealmId, ResourceIndicator,
        TenantContext, TenantId,
    };
    use url::Url;

    use super::*;

    fn client() -> Client {
        Client::new(
            ClientId::generate(),
            TenantContext::new(TenantId::generate()).realm(RealmId::generate()),
            "app".parse().unwrap(),
        )
    }

    #[test]
    fn requests_name_their_resources_unless_their_grant_inherits_them() {
        let client = client();
        let plain =
            AuthorizationRequest::openid_connect(Url::parse("https://app.example/cb").unwrap());
        let naming = plain.clone().with_oidc(|oidc| OidcRequest {
            resources: BTreeSet::from([ResourceIndicator::parse("https://api.example").unwrap()]),
            ..oidc
        });
        let authorize = |request| PolicyEvent::Authorize {
            client: &client,
            request,
            pushed: false,
            form: crate::authorize::RequestForm::Parameters,
        };
        assert!(ResourceIndicators.check(&authorize(&plain)).is_err());
        assert!(ResourceIndicators.check(&authorize(&naming)).is_ok());

        let token = |grant, resources| PolicyEvent::Token {
            client: &client,
            grant,
            dpop: false,
            certificate: false,
            resources,
        };
        assert!(
            ResourceIndicators
                .check(&token(GrantType::ClientCredentials, false))
                .is_err()
        );
        assert!(
            ResourceIndicators
                .check(&token(GrantType::ClientCredentials, true))
                .is_ok()
        );
        assert!(
            ResourceIndicators
                .check(&token(GrantType::RefreshToken, false))
                .is_ok()
        );
        assert!(
            ResourceIndicators
                .check(&token(GrantType::DeviceCode, false))
                .is_err()
        );
    }
}
