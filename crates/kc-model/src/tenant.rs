use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::Timestamp;
use crate::context::{EntityKind, TenantContext, TenantScoped};
use crate::error::ValidationError;
use crate::ids::TenantId;
use crate::limits::TenantLimits;
use crate::names::{DomainName, TenantName};

const DOMAINS_FIELD: &str = "domains";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tenant {
    pub id: TenantId,
    pub name: TenantName,
    pub display_name: Option<String>,
    /// A disabled tenant serves no logins or tokens in any of its realms.
    pub enabled: bool,
    /// Host names of its own, besides the server's addresses of the tenant.
    pub domains: TenantDomains,
    #[serde(default)]
    pub limits: TenantLimits,
    pub created_at: Timestamp,
}

impl Tenant {
    #[must_use]
    pub fn new(id: TenantId, name: TenantName, created_at: Timestamp) -> Self {
        Self {
            id,
            name,
            display_name: None,
            enabled: true,
            domains: TenantDomains::default(),
            limits: TenantLimits::default(),
            created_at,
        }
    }

    #[must_use]
    pub fn with_domains(self, domains: TenantDomains) -> Self {
        Self { domains, ..self }
    }

    #[must_use]
    pub fn with_limits(self, limits: TenantLimits) -> Self {
        Self { limits, ..self }
    }

    #[must_use]
    pub fn with_display_name(self, display_name: impl Into<String>) -> Self {
        Self {
            display_name: Some(display_name.into()),
            ..self
        }
    }

    #[must_use]
    pub const fn context(&self) -> TenantContext {
        TenantContext::new(self.id)
    }
}

impl TenantScoped for Tenant {
    const KIND: EntityKind = EntityKind::Tenant;

    fn tenant_id(&self) -> TenantId {
        self.id
    }
}

/// How a request names its tenant: by name (a path segment or a host label below the server's
/// domain), or by one of the tenant's own domains.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum TenantAddress {
    Name(TenantName),
    Domain(DomainName),
}

/// A tenant's own host names. Each belongs to one tenant only. The canonical domain, if any, is
/// the host of every issuer of the tenant; aliases reach the tenant too.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "UncheckedDomains", into = "UncheckedDomains")]
pub struct TenantDomains {
    canonical: Option<DomainName>,
    aliases: BTreeMap<DomainName, AliasMode>,
}

/// What an alias does with requests.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AliasMode {
    /// Answers everything, under the tenant's issuers.
    Serve,
    /// Sends browsers on to the canonical domain and answers the rest (tokens, keys, user
    /// info) itself.
    Redirect,
}

impl TenantDomains {
    /// Fails when a domain is both canonical and an alias, or when an alias redirects without a
    /// canonical domain to redirect to.
    pub fn new(
        canonical: Option<DomainName>,
        aliases: BTreeMap<DomainName, AliasMode>,
    ) -> Result<Self, ValidationError> {
        if canonical
            .as_ref()
            .is_some_and(|canonical| aliases.contains_key(canonical))
        {
            return Err(ValidationError::malformed(
                DOMAINS_FIELD,
                "the canonical domain cannot also be an alias",
            ));
        }
        if canonical.is_none() && aliases.values().any(|mode| *mode == AliasMode::Redirect) {
            return Err(ValidationError::malformed(
                DOMAINS_FIELD,
                "aliases redirect to a canonical domain, and there is none",
            ));
        }
        Ok(Self { canonical, aliases })
    }

    pub fn canonical(&self) -> Option<&DomainName> {
        self.canonical.as_ref()
    }

    pub fn aliases(&self) -> &BTreeMap<DomainName, AliasMode> {
        &self.aliases
    }

    /// Every host name of the tenant.
    pub fn hosts(&self) -> impl Iterator<Item = &DomainName> {
        self.canonical.iter().chain(self.aliases.keys())
    }

    /// Where browsers arriving at `host` belong instead, if elsewhere.
    pub fn redirect(&self, host: &DomainName) -> Option<&DomainName> {
        self.canonical
            .as_ref()
            .filter(|_| self.aliases.get(host) == Some(&AliasMode::Redirect))
    }
}

#[derive(Serialize, Deserialize)]
struct UncheckedDomains {
    canonical: Option<DomainName>,
    aliases: BTreeMap<DomainName, AliasMode>,
}

impl TryFrom<UncheckedDomains> for TenantDomains {
    type Error = ValidationError;

    fn try_from(domains: UncheckedDomains) -> Result<Self, Self::Error> {
        Self::new(domains.canonical, domains.aliases)
    }
}

impl From<TenantDomains> for UncheckedDomains {
    fn from(domains: TenantDomains) -> Self {
        Self {
            canonical: domains.canonical,
            aliases: domains.aliases,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn domain(name: &str) -> DomainName {
        name.parse().unwrap()
    }

    #[test]
    fn aliases_redirect_browsers_to_the_canonical_domain() {
        let aliases = BTreeMap::from([
            (domain("acme.example"), AliasMode::Redirect),
            (domain("old.example"), AliasMode::Serve),
        ]);
        let domains =
            TenantDomains::new(Some(domain("login.acme.example")), aliases.clone()).unwrap();
        assert_eq!(
            domains.redirect(&domain("acme.example")),
            Some(&domain("login.acme.example"))
        );
        assert_eq!(domains.redirect(&domain("old.example")), None);
        assert_eq!(domains.redirect(&domain("login.acme.example")), None);
        assert_eq!(domains.hosts().count(), 3);
        assert!(TenantDomains::new(None, aliases).is_err());
        assert!(
            TenantDomains::new(
                Some(domain("old.example")),
                BTreeMap::from([(domain("old.example"), AliasMode::Serve)])
            )
            .is_err()
        );
    }
}
