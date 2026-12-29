use kc_model::{DomainName, RealmName, Tenant, TenantAddress, TenantName};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::config::PublicUrl;
use crate::paths::{REALMS_SEGMENT, TENANT_SCOPE, TENANT_SEGMENT, TENANT_VARIABLE, separator};

/// How a request names its tenant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum TenantResolution {
    /// `/t/{tenant}/realms/{realm}/...`
    Path,
    /// `{tenant}.{domain}/realms/{realm}/...`
    Host {
        /// The domain tenants are subdomains of, e.g. `id.example.com`.
        domain: DomainName,
    },
}

impl TenantResolution {
    /// The tenant a request names: by the `{tenant}` path segment or the host's label below the
    /// server's domain, otherwise by the host as one of the tenants' own domains.
    pub fn address(&self, host: Option<&str>, path_tenant: Option<&str>) -> Option<TenantAddress> {
        let host = host.map(without_port);
        match (self, path_tenant) {
            (Self::Path, Some(tenant)) => TenantName::parse(tenant).ok().map(TenantAddress::Name),
            (Self::Host { domain }, _) => host
                .and_then(|host| label_below(host, domain))
                .map(TenantAddress::Name)
                .or_else(|| host.and_then(own_domain)),
            (Self::Path, None) => host.and_then(own_domain),
        }
    }

    /// Issuer (base URL) of a realm: on the tenant's canonical domain when it has one.
    pub fn issuer(&self, public_url: &PublicUrl, tenant: &Tenant, realm: &RealmName) -> String {
        let realm_path = [
            separator::PATH,
            REALMS_SEGMENT,
            separator::PATH,
            realm.as_str(),
        ]
        .concat();
        let base = match (tenant.domains.canonical(), self) {
            (Some(canonical), _) => origin(public_url, canonical.as_str()),
            (None, Self::Path) => [
                public_url.as_str().trim_end_matches(separator::PATH),
                separator::PATH,
                TENANT_SEGMENT,
                separator::PATH,
                tenant.name.as_str(),
            ]
            .concat(),
            (None, Self::Host { domain }) => origin(
                public_url,
                &[
                    tenant.name.as_str(),
                    &separator::HOST_LABEL.to_string(),
                    domain.as_str(),
                ]
                .concat(),
            ),
        };
        [base, realm_path].concat()
    }

    /// Whether `tenant`'s realms are served on a host no other tenant shares: in host mode, or
    /// on the tenant's canonical domain.
    pub fn own_host(&self, tenant: &Tenant) -> bool {
        matches!(self, Self::Host { .. }) || tenant.domains.canonical().is_some()
    }

    /// Whether the server answers `domain` itself: its public host and, in host mode, its
    /// domain and every name below it.
    pub fn reserves(&self, public_url: &PublicUrl, domain: &DomainName) -> bool {
        let public = public_url.host() == domain.as_str();
        let below = match self {
            Self::Path => false,
            Self::Host { domain: own } => {
                domain == own
                    || domain
                        .as_str()
                        .strip_suffix(own.as_str())
                        .is_some_and(|prefix| prefix.ends_with(separator::HOST_LABEL))
            }
        };
        public || below
    }

    /// The URL of every tenant's routes with the tenant as the `{tenant}` variable.
    pub fn tenant_url_template(&self, public_url: &PublicUrl) -> UrlTemplate {
        let base = public_url.as_str().trim_end_matches(separator::PATH);
        UrlTemplate(match self {
            Self::Path => [base, TENANT_SCOPE].concat(),
            Self::Host { domain } => {
                let port = public_url
                    .port()
                    .map(|port| [separator::PORT.to_string(), port.to_string()].concat())
                    .unwrap_or_default();
                [
                    public_url.scheme(),
                    separator::SCHEME,
                    TENANT_VARIABLE,
                    &separator::HOST_LABEL.to_string(),
                    domain.as_str(),
                    &port,
                ]
                .concat()
            }
        })
    }
}

/// The path the routes of `realm` start with when the path names its tenant.
pub fn path_of(tenant: &TenantName, realm: &RealmName) -> String {
    [
        separator::PATH,
        TENANT_SEGMENT,
        separator::PATH,
        tenant.as_str(),
        separator::PATH,
        REALMS_SEGMENT,
        separator::PATH,
        realm.as_str(),
    ]
    .concat()
}

/// `public_url`'s scheme and port with `host`: where a tenant's own domain is served.
pub fn origin(public_url: &PublicUrl, host: &str) -> String {
    let port = public_url
        .port()
        .map(|port| [separator::PORT.to_string(), port.to_string()].concat())
        .unwrap_or_default();
    [public_url.scheme(), separator::SCHEME, host, &port].concat()
}

/// The `Host` header's name as a domain, if it is one.
pub fn host_domain(host: &str) -> Option<DomainName> {
    DomainName::parse(without_port(host)).ok()
}

fn without_port(host: &str) -> &str {
    host.split(separator::PORT).next().unwrap_or(host)
}

/// The tenant named by the one label of `host` below `domain`.
fn label_below(host: &str, domain: &DomainName) -> Option<TenantName> {
    host.strip_suffix(domain.as_str())
        .and_then(|prefix| prefix.strip_suffix(separator::HOST_LABEL))
        .filter(|label| !label.contains(separator::HOST_LABEL))
        .and_then(|label| TenantName::parse(label).ok())
}

fn own_domain(host: &str) -> Option<TenantAddress> {
    DomainName::parse(host).ok().map(TenantAddress::Domain)
}

/// A URL with variables in braces, as OpenAPI server URLs write them; not a valid URL until
/// they are filled in, so not a URL.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct UrlTemplate(String);

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use kc_model::{TenantDomains, TenantId, Timestamp};

    use super::*;

    fn host_mode() -> TenantResolution {
        TenantResolution::Host {
            domain: DomainName::parse("auth.example.com").unwrap(),
        }
    }

    fn name(tenant: &str) -> TenantAddress {
        TenantAddress::Name(tenant.parse().unwrap())
    }

    fn domain(host: &str) -> TenantAddress {
        TenantAddress::Domain(host.parse().unwrap())
    }

    #[test]
    fn host_mode_takes_the_first_label_or_the_whole_host() {
        let resolve = |host| host_mode().address(Some(host), None);
        assert_eq!(resolve("acme.auth.example.com"), Some(name("acme")));
        assert_eq!(resolve("acme.auth.example.com:8443"), Some(name("acme")));
        assert_eq!(
            resolve("login.acme.example"),
            Some(domain("login.acme.example"))
        );
        assert_eq!(
            resolve("a.b.auth.example.com"),
            Some(domain("a.b.auth.example.com"))
        );
        assert_eq!(resolve("bad host"), None);
    }

    #[test]
    fn path_mode_uses_the_path_segment_or_the_host() {
        let path = TenantResolution::Path;
        assert_eq!(path.address(Some("x"), Some("acme")), Some(name("acme")));
        assert_eq!(path.address(None, Some("Not Valid")), None);
        assert_eq!(
            path.address(Some("login.acme.example:443"), None),
            Some(domain("login.acme.example"))
        );
    }

    #[test]
    fn issuers_use_the_canonical_domain_when_there_is_one() {
        let tenant = Tenant::new(
            TenantId::generate(),
            "acme".parse().unwrap(),
            Timestamp::now(),
        );
        let realm = RealmName::parse("main").unwrap();
        let public = PublicUrl::parse("https://auth.example.com:8443/").unwrap();
        assert_eq!(
            TenantResolution::Path.issuer(&public, &tenant, &realm),
            "https://auth.example.com:8443/t/acme/realms/main"
        );
        assert_eq!(
            host_mode().issuer(&public, &tenant, &realm),
            "https://acme.auth.example.com:8443/realms/main"
        );
        let own = tenant.with_domains(
            TenantDomains::new(Some("login.acme.example".parse().unwrap()), BTreeMap::new())
                .unwrap(),
        );
        for mode in [TenantResolution::Path, host_mode()] {
            assert_eq!(
                mode.issuer(&public, &own, &realm),
                "https://login.acme.example:8443/realms/main"
            );
        }
    }

    #[test]
    fn realms_named_by_path_live_below_their_tenant() {
        let path = path_of(&"acme".parse().unwrap(), &"main".parse().unwrap());
        assert_eq!(path, "/t/acme/realms/main");
    }

    #[test]
    fn the_servers_own_names_are_reserved() {
        let public = PublicUrl::parse("https://auth.example.com/").unwrap();
        let reserved =
            |mode: &TenantResolution, host: &str| mode.reserves(&public, &host.parse().unwrap());
        assert!(reserved(&TenantResolution::Path, "auth.example.com"));
        assert!(!reserved(&TenantResolution::Path, "acme.auth.example.com"));
        assert!(reserved(&host_mode(), "acme.auth.example.com"));
        assert!(!reserved(&host_mode(), "notauth.example.com"));
        assert!(!reserved(&host_mode(), "login.acme.example"));
    }
}
