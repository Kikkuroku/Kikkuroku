use std::collections::BTreeMap;

use kc_model::validation::{Refused, Validated, validated};
use kc_model::{
    AliasMode, DomainName, Invalid, Secret, Tenant, TenantDomains, TenantId, TenantName, Timestamp,
    Username,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::{LimitsRepresentation, yes};
use crate::vocabulary::field;

/// A tenant of the installation: realms isolated from every other tenant's.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TenantRepresentation {
    /// Read-only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<TenantId>,
    /// Part of every URL and issuer of the tenant; sending another name is an error.
    pub name: TenantName,
    #[serde(default)]
    pub display_name: Option<String>,
    /// A suspended tenant serves no logins or tokens, and its admins cannot sign in to the
    /// admin API.
    #[serde(default = "yes")]
    pub enabled: bool,
    #[serde(default)]
    pub domains: DomainsRepresentation,
    #[serde(default)]
    pub limits: LimitsRepresentation,
    /// Read-only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at: Option<Timestamp>,
}

/// A tenant's own host names; each belongs to one tenant only.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct DomainsRepresentation {
    /// The host of every issuer of the tenant; without one, issuers use the server's address of
    /// the tenant.
    pub canonical: Option<DomainName>,
    /// Other host names reaching the tenant.
    pub aliases: BTreeMap<DomainName, AliasModeRepresentation>,
}

/// What an alias does with requests.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AliasModeRepresentation {
    /// Answers everything, under the tenant's issuers.
    Serve,
    /// Sends browsers on to the canonical domain and answers the rest itself; needs a canonical
    /// domain.
    Redirect,
}

impl From<&TenantDomains> for DomainsRepresentation {
    fn from(domains: &TenantDomains) -> Self {
        Self {
            canonical: domains.canonical().cloned(),
            aliases: domains
                .aliases()
                .iter()
                .map(|(domain, mode)| {
                    let mode = match mode {
                        AliasMode::Serve => AliasModeRepresentation::Serve,
                        AliasMode::Redirect => AliasModeRepresentation::Redirect,
                    };
                    (domain.clone(), mode)
                })
                .collect(),
        }
    }
}

impl DomainsRepresentation {
    pub fn domains(self) -> Result<TenantDomains, Refused> {
        let aliases = self
            .aliases
            .into_iter()
            .map(|(domain, mode)| {
                let mode = match mode {
                    AliasModeRepresentation::Serve => AliasMode::Serve,
                    AliasModeRepresentation::Redirect => AliasMode::Redirect,
                };
                (domain, mode)
            })
            .collect();
        TenantDomains::new(self.canonical, aliases)
            .map_err(|error| Refused::new(field::DOMAINS, error))
    }
}

impl From<&Tenant> for TenantRepresentation {
    fn from(tenant: &Tenant) -> Self {
        Self {
            id: Some(tenant.id),
            name: tenant.name.clone(),
            display_name: tenant.display_name.clone(),
            enabled: tenant.enabled,
            domains: DomainsRepresentation::from(&tenant.domains),
            limits: LimitsRepresentation::from(&tenant.limits),
            created_at: Some(tenant.created_at),
        }
    }
}

impl TenantRepresentation {
    pub fn apply(self, tenant: Tenant) -> Validated<Tenant> {
        let renamed =
            (self.name != tenant.name).then(|| Refused::new(field::NAME, Invalid::Immutable));
        match self.domains.domains() {
            Ok(domains) => validated(
                Tenant {
                    display_name: self.display_name,
                    enabled: self.enabled,
                    domains,
                    limits: self.limits.into(),
                    ..tenant
                },
                renamed,
            ),
            Err(error) => Err(renamed.into_iter().chain([error]).collect()),
        }
    }
}

/// A tenant to create, with the first administrator of its admin realm.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NewTenant {
    pub name: TenantName,
    #[serde(default)]
    pub display_name: Option<String>,
    #[serde(default = "yes")]
    pub enabled: bool,
    #[serde(default)]
    pub domains: DomainsRepresentation,
    #[serde(default)]
    pub limits: LimitsRepresentation,
    /// Without one, only operators administer the tenant until they appoint an administrator.
    #[serde(default)]
    pub admin: Option<TenantAdmin>,
}

impl NewTenant {
    pub fn tenant(&self, id: TenantId, now: Timestamp) -> Validated<Tenant> {
        let domains = self
            .domains
            .clone()
            .domains()
            .map_err(|error| vec![error])?;
        Ok(Tenant {
            display_name: self.display_name.clone(),
            enabled: self.enabled,
            domains,
            limits: self.limits.into(),
            ..Tenant::new(id, self.name.clone(), now)
        })
    }
}

/// A user of the new tenant's admin realm holding `realm-admin`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TenantAdmin {
    pub username: Username,
    /// Write-only.
    pub password: Secret,
    /// The password must be changed at the first login.
    #[serde(default = "yes")]
    pub temporary: bool,
}

#[cfg(test)]
mod tests {
    use kc_model::Timestamp;

    use super::*;

    #[test]
    fn tenants_keep_their_name() {
        let tenant = Tenant::new(
            TenantId::generate(),
            "acme".parse().unwrap(),
            Timestamp::now(),
        );
        let suspended = TenantRepresentation {
            enabled: false,
            display_name: Some("Acme".to_owned()),
            ..TenantRepresentation::from(&tenant)
        };
        let applied = suspended.clone().apply(tenant.clone()).unwrap();
        assert!(!applied.enabled);
        assert_eq!(TenantRepresentation::from(&applied), suspended);
        let renamed = TenantRepresentation {
            name: "other".parse().unwrap(),
            ..suspended
        };
        assert_eq!(
            renamed.apply(tenant.clone()).unwrap_err()[0]
                .at()
                .to_string(),
            field::NAME
        );
        let redirecting_nowhere = TenantRepresentation {
            domains: DomainsRepresentation {
                canonical: None,
                aliases: BTreeMap::from([(
                    "acme.example".parse().unwrap(),
                    AliasModeRepresentation::Redirect,
                )]),
            },
            ..TenantRepresentation::from(&tenant)
        };
        assert_eq!(
            redirecting_nowhere.apply(tenant).unwrap_err()[0]
                .at()
                .to_string(),
            field::DOMAINS
        );
    }
}
