use std::collections::BTreeSet;

use kc_model::{Client, ResourceIndicator};
use serde::{Deserialize, Serialize};

use crate::error::{OAuthResult, Reason};
use crate::params::Params;
use crate::vocabulary::param;

/// What access tokens keep to: the clients a token exchange asked for (`audience`, RFC 8693)
/// and the resources a grant is for (`resource`, RFC 8707). Unrestricted tokens keep the
/// audiences their mappers give.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AudienceRestriction {
    /// Client ids: tokens keep only these of their audiences, and only their client roles.
    #[serde(
        rename = "requested_audience",
        default,
        skip_serializing_if = "BTreeSet::is_empty"
    )]
    pub clients: BTreeSet<String>,
    /// Audiences of the tokens, whatever their mappers give.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub resources: BTreeSet<ResourceIndicator>,
}

impl AudienceRestriction {
    pub fn of_resources(resources: BTreeSet<ResourceIndicator>) -> Self {
        Self {
            resources,
            ..Self::default()
        }
    }

    #[must_use]
    pub fn with_clients(self, clients: BTreeSet<String>) -> Self {
        Self { clients, ..self }
    }

    pub fn is_unrestricted(&self) -> bool {
        self.clients.is_empty() && self.resources.is_empty()
    }

    /// The restriction of an access token from a grant restricted by `self` that asks for the
    /// `requested` resources: these when there are any, each one of the grant's when the grant
    /// has resources; else the grant's own. Every resource it keeps to has to be allowed for
    /// `client`.
    pub fn narrowed(
        &self,
        requested: BTreeSet<ResourceIndicator>,
        client: &Client,
    ) -> OAuthResult<Self> {
        let outside: Vec<String> = if self.resources.is_empty() {
            Vec::new()
        } else {
            requested
                .difference(&self.resources)
                .map(ToString::to_string)
                .collect()
        };
        if !outside.is_empty() {
            return Err(Reason::ResourcesOutsideGrant(outside).into());
        }
        let narrowed = if requested.is_empty() {
            self.clone()
        } else {
            Self {
                resources: requested,
                ..self.clone()
            }
        };
        allowed(client, &narrowed.resources)?;
        Ok(narrowed)
    }

    /// The audiences of a restricted token whose mappers give `mapped`: those of the clients,
    /// then the resources.
    pub(crate) fn kept(&self, mapped: &BTreeSet<String>) -> BTreeSet<String> {
        mapped
            .intersection(&self.clients)
            .cloned()
            .chain(self.resources.iter().map(ToString::to_string))
            .collect()
    }
}

/// The `resource` parameters of `params` (RFC 8707 section 2).
pub(crate) fn requested_resources(params: &Params) -> OAuthResult<BTreeSet<ResourceIndicator>> {
    params
        .values(param::RESOURCE)
        .into_iter()
        .map(|raw| ResourceIndicator::parse(raw).map_err(|_| Reason::InvalidResource.into()))
        .collect()
}

/// Refused unless `client` may ask for every one of `resources`.
pub(crate) fn allowed(client: &Client, resources: &BTreeSet<ResourceIndicator>) -> OAuthResult<()> {
    let permitted = client.oidc().map(|settings| &settings.allowed_resources);
    let refused: Vec<String> = resources
        .iter()
        .filter(|resource| permitted.is_none_or(|permitted| !permitted.contains(*resource)))
        .map(ToString::to_string)
        .collect();
    if refused.is_empty() {
        Ok(())
    } else {
        Err(Reason::ResourcesNotAllowed(refused).into())
    }
}

#[cfg(test)]
mod tests {
    use kc_model::{ClientId, OidcSettings, RealmId, TenantContext, TenantId};

    use super::*;

    const ORDERS: &str = "https://orders.example";
    const BILLING: &str = "https://billing.example";
    const STOCK: &str = "https://stock.example";
    const BACKEND: &str = "backend";

    fn resources(raw: &[&str]) -> BTreeSet<ResourceIndicator> {
        raw.iter()
            .map(|resource| ResourceIndicator::parse(resource).unwrap())
            .collect()
    }

    fn client(allowed: &[&str]) -> Client {
        Client::new(
            ClientId::generate(),
            TenantContext::new(TenantId::generate()).realm(RealmId::generate()),
            BACKEND.parse().unwrap(),
        )
        .with_oidc(OidcSettings {
            allowed_resources: resources(allowed),
            ..OidcSettings::default()
        })
    }

    #[test]
    fn requests_narrow_the_grants_resources() {
        let client = client(&[ORDERS, BILLING, STOCK]);
        let granted = AudienceRestriction::of_resources(resources(&[ORDERS, BILLING]));
        assert_eq!(
            granted.narrowed(resources(&[ORDERS]), &client).unwrap(),
            AudienceRestriction::of_resources(resources(&[ORDERS]))
        );
        assert_eq!(granted.narrowed(BTreeSet::new(), &client).unwrap(), granted);
        assert_eq!(
            granted
                .narrowed(resources(&[ORDERS, STOCK]), &client)
                .unwrap_err()
                .reason(),
            &Reason::ResourcesOutsideGrant(vec![STOCK.to_owned()])
        );
        let unrestricted = AudienceRestriction::default();
        assert_eq!(
            unrestricted.narrowed(resources(&[STOCK]), &client).unwrap(),
            AudienceRestriction::of_resources(resources(&[STOCK]))
        );
    }

    #[test]
    fn only_allowed_resources_are_kept_to() {
        let client = client(&[ORDERS]);
        assert_eq!(
            AudienceRestriction::default()
                .narrowed(resources(&[ORDERS, BILLING]), &client)
                .unwrap_err()
                .reason(),
            &Reason::ResourcesNotAllowed(vec![BILLING.to_owned()])
        );
        let withdrawn = AudienceRestriction::of_resources(resources(&[BILLING]));
        assert_eq!(
            withdrawn
                .narrowed(BTreeSet::new(), &client)
                .unwrap_err()
                .reason(),
            &Reason::ResourcesNotAllowed(vec![BILLING.to_owned()])
        );
    }

    #[test]
    fn restricted_tokens_keep_the_requested_clients_and_the_resources() {
        let mapped = BTreeSet::from([BACKEND.to_owned(), ORDERS.to_owned()]);
        let restriction = AudienceRestriction::of_resources(resources(&[BILLING]))
            .with_clients(BTreeSet::from([BACKEND.to_owned()]));
        assert_eq!(
            restriction.kept(&mapped),
            BTreeSet::from([BACKEND.to_owned(), BILLING.to_owned()])
        );
    }

    #[test]
    fn malformed_resources_are_invalid_targets() {
        let params = Params::parse([
            (param::RESOURCE.to_owned(), ORDERS.to_owned()),
            (param::RESOURCE.to_owned(), BACKEND.to_owned()),
        ])
        .unwrap();
        assert_eq!(
            requested_resources(&params).unwrap_err().reason(),
            &Reason::InvalidResource
        );
    }
}
