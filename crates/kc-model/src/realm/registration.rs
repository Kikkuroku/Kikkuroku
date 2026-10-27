use std::collections::BTreeSet;
use std::fmt;
use std::net::IpAddr;
use std::num::NonZeroU32;

use serde::{Deserialize, Serialize};
use url::Host;

use crate::client::RegistrationAuth;
use crate::error::ValidationError;
use crate::names::{DomainName, ScopeName};

const DEFAULT_MAX_CLIENTS: NonZeroU32 = NonZeroU32::new(200).unwrap();
/// Before a domain whose subdomains are trusted as well.
const SUBDOMAINS: &str = "*.";
/// Between the labels of a domain name.
const LABEL_SEPARATOR: char = '.';
const TRUSTED_HOST: &str = "trusted host";

/// The policies dynamic client registration (RFC 7591, RFC 7592) applies, by how a request is
/// authorized. A client is managed under the policies of the way it was registered.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegistrationPolicies {
    pub anonymous: Vec<RegistrationPolicy>,
    pub authenticated: Vec<RegistrationPolicy>,
}

impl RegistrationPolicies {
    #[must_use]
    pub fn of(&self, auth: RegistrationAuth) -> &[RegistrationPolicy] {
        match auth {
            RegistrationAuth::Anonymous => &self.anonymous,
            RegistrationAuth::Authenticated => &self.authenticated,
        }
    }
}

/// Anonymous requests have to come from trusted hosts (none by default) and register clients
/// that ask for consent, have no full scope and keep to the realm's default client scopes, up
/// to 200 clients in the realm. Authenticated requests keep to the default client scopes.
impl Default for RegistrationPolicies {
    fn default() -> Self {
        Self {
            anonymous: vec![
                RegistrationPolicy::TrustedHosts(TrustedHosts {
                    hosts: BTreeSet::new(),
                    checks: BTreeSet::from([HostCheck::Sender, HostCheck::ClientUris]),
                }),
                RegistrationPolicy::ConsentRequired,
                RegistrationPolicy::FullScopeDisabled,
                RegistrationPolicy::MaxClients {
                    limit: DEFAULT_MAX_CLIENTS,
                },
                RegistrationPolicy::AllowedScopes(AllowedScopes::default()),
            ],
            authenticated: vec![RegistrationPolicy::AllowedScopes(AllowedScopes::default())],
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum RegistrationPolicy {
    TrustedHosts(TrustedHosts),
    /// New clients ask users for consent.
    ConsentRequired,
    /// New clients carry only the roles of their scope mappings.
    FullScopeDisabled,
    /// New clients start disabled, and their registration access tokens work once an
    /// administrator enables them.
    ClientDisabled,
    /// Registrations are refused once the realm holds `limit` clients.
    MaxClients {
        limit: NonZeroU32,
    },
    AllowedScopes(AllowedScopes),
}

/// Hosts that requests come from, or that a client's URIs point to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustedHosts {
    pub hosts: BTreeSet<TrustedHost>,
    pub checks: BTreeSet<HostCheck>,
}

/// What [`TrustedHosts`] checks.
#[cfg_attr(feature = "openapi", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HostCheck {
    /// The address a request comes from is a trusted one, or one a trusted name resolves to.
    Sender,
    /// The redirect URIs and the other URLs a client registers point to trusted hosts.
    ClientUris,
}

/// A host trusted by [`TrustedHosts`]: `192.0.2.1`, `app.example.com`, or `*.example.com`
/// for a domain and its subdomains.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub enum TrustedHost {
    Address(IpAddr),
    Name(DomainName),
    Subdomains(DomainName),
}

impl TrustedHost {
    pub fn parse(raw: &str) -> Result<Self, ValidationError> {
        let raw = raw.trim();
        if let Some(domain) = raw.strip_prefix(SUBDOMAINS) {
            return DomainName::parse(domain).map(Self::Subdomains);
        }
        raw.parse::<IpAddr>()
            .map(Self::Address)
            .or_else(|_| DomainName::parse(raw).map(Self::Name))
            .map_err(|err| ValidationError::malformed(TRUSTED_HOST, err.to_string()))
    }

    /// Whether `host`, as a URL names it, is this host or one of its subdomains.
    #[must_use]
    pub fn covers(&self, host: &Host<&str>) -> bool {
        match (self, host) {
            (Self::Address(trusted), Host::Ipv4(address)) => *trusted == IpAddr::V4(*address),
            (Self::Address(trusted), Host::Ipv6(address)) => *trusted == IpAddr::V6(*address),
            (Self::Name(trusted), Host::Domain(name)) => trusted.as_str() == *name,
            (Self::Subdomains(trusted), Host::Domain(name)) => name
                .strip_suffix(trusted.as_str())
                .is_some_and(|prefix| prefix.is_empty() || prefix.ends_with(LABEL_SEPARATOR)),
            _ => false,
        }
    }
}

impl fmt::Display for TrustedHost {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Address(address) => address.fmt(f),
            Self::Name(name) => f.write_str(name.as_str()),
            Self::Subdomains(name) => write!(f, "{SUBDOMAINS}{}", name.as_str()),
        }
    }
}

impl TryFrom<String> for TrustedHost {
    type Error = ValidationError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(&value)
    }
}

impl From<TrustedHost> for String {
    fn from(value: TrustedHost) -> Self {
        value.to_string()
    }
}

/// The client scopes registered clients may use: `scopes`, and with `realm_defaults` the
/// realm's default and optional client scopes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AllowedScopes {
    pub scopes: BTreeSet<ScopeName>,
    pub realm_defaults: bool,
}

impl Default for AllowedScopes {
    fn default() -> Self {
        Self {
            scopes: BTreeSet::new(),
            realm_defaults: true,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ADDRESS: &str = "192.0.2.1";
    const NAME: &str = "App.Example.com";
    const SUBDOMAINS_OF: &str = "*.example.com";
    const EXAMPLE: &str = "example.com";
    const SUBDOMAIN: &str = "app.example.com";
    const LOOKALIKE: &str = "badexample.com";
    const MALFORMED: &str = "exa_mple.com";

    fn host(raw: &str) -> Host<&str> {
        raw.parse::<IpAddr>()
            .map_or(Host::Domain(raw), |address| match address {
                IpAddr::V4(address) => Host::Ipv4(address),
                IpAddr::V6(address) => Host::Ipv6(address),
            })
    }

    #[test]
    fn trusted_hosts_parse_back_from_their_text() {
        for raw in [ADDRESS, SUBDOMAIN, SUBDOMAINS_OF] {
            let parsed = TrustedHost::parse(raw).unwrap();
            assert_eq!(parsed.to_string(), raw);
        }
        assert_eq!(
            TrustedHost::parse(NAME).unwrap().to_string(),
            NAME.to_lowercase()
        );
        assert!(TrustedHost::parse(MALFORMED).is_err());
    }

    #[test]
    fn subdomains_are_covered_by_their_domain() {
        let domain = TrustedHost::parse(SUBDOMAINS_OF).unwrap();
        assert!(domain.covers(&host(EXAMPLE)));
        assert!(domain.covers(&host(SUBDOMAIN)));
        assert!(!domain.covers(&host(LOOKALIKE)));
        let name = TrustedHost::parse(SUBDOMAIN).unwrap();
        assert!(name.covers(&host(SUBDOMAIN)));
        assert!(!name.covers(&host(EXAMPLE)));
        let address = TrustedHost::parse(ADDRESS).unwrap();
        assert!(address.covers(&host(ADDRESS)));
        assert!(!address.covers(&host(EXAMPLE)));
    }
}
