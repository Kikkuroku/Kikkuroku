use kc_model::{DomainName, RealmName, TenantName};
use serde::{Deserialize, Serialize};
use url::Url;

use crate::paths::{REALMS_SEGMENT, TENANT_SCOPE, TENANT_SEGMENT, TENANT_VARIABLE, separator};

/// How a request names its tenant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum TenantResolution {
    /// `/t/{tenant}/realms/{realm}/...`
    Path,
    /// `{tenant}.{domain}/realms/{realm}/...`
    Host { domain: DomainName },
}

impl TenantResolution {
    /// The tenant addressed by the `Host` header or the `{tenant}` path segment.
    pub fn tenant_name(&self, host: Option<&str>, path_tenant: Option<&str>) -> Option<TenantName> {
        match self {
            Self::Path => path_tenant.and_then(|tenant| TenantName::parse(tenant).ok()),
            Self::Host { domain } => host
                .map(|host| host.split(separator::PORT).next().unwrap_or(host))
                .and_then(|host| host.strip_suffix(domain.as_str()))
                .and_then(|prefix| prefix.strip_suffix(separator::HOST_LABEL))
                .filter(|label| !label.contains(separator::HOST_LABEL))
                .and_then(|label| TenantName::parse(label).ok()),
        }
    }

    /// Issuer (base URL) of a realm.
    pub fn issuer(&self, public_url: &Url, tenant: &TenantName, realm: &RealmName) -> String {
        let base = public_url.as_str().trim_end_matches(separator::PATH);
        let realm_path = [
            separator::PATH,
            REALMS_SEGMENT,
            separator::PATH,
            realm.as_str(),
        ]
        .concat();
        match self {
            Self::Path => [
                base,
                separator::PATH,
                TENANT_SEGMENT,
                separator::PATH,
                tenant.as_str(),
                &realm_path,
            ]
            .concat(),
            Self::Host { domain } => {
                let port = public_url
                    .port()
                    .map(|port| [separator::PORT.to_string(), port.to_string()].concat())
                    .unwrap_or_default();
                [
                    public_url.scheme(),
                    separator::SCHEME,
                    tenant.as_str(),
                    &separator::HOST_LABEL.to_string(),
                    domain.as_str(),
                    &port,
                    &realm_path,
                ]
                .concat()
            }
        }
    }

    /// The URL of every tenant's routes with the tenant as the `{tenant}` variable.
    pub fn tenant_url_template(&self, public_url: &Url) -> UrlTemplate {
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

/// A URL with variables in braces, as OpenAPI server URLs write them; not a valid URL until
/// they are filled in, so not a [`Url`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct UrlTemplate(String);

#[cfg(test)]
mod tests {
    use super::*;

    fn host_mode() -> TenantResolution {
        TenantResolution::Host {
            domain: DomainName::parse("auth.example.com").unwrap(),
        }
    }

    #[test]
    fn host_mode_takes_the_first_label() {
        let resolve = |host| host_mode().tenant_name(Some(host), None).map(String::from);
        assert_eq!(resolve("acme.auth.example.com").as_deref(), Some("acme"));
        assert_eq!(
            resolve("acme.auth.example.com:8443").as_deref(),
            Some("acme")
        );
        assert_eq!(resolve("auth.example.com"), None);
        assert_eq!(resolve("a.b.auth.example.com"), None);
        assert_eq!(resolve("acme.evil.com"), None);
    }

    #[test]
    fn path_mode_uses_the_path_segment() {
        assert_eq!(
            TenantResolution::Path
                .tenant_name(Some("x"), Some("acme"))
                .map(String::from)
                .as_deref(),
            Some("acme")
        );
        assert_eq!(
            TenantResolution::Path.tenant_name(None, Some("Not Valid")),
            None
        );
    }

    #[test]
    fn issuers_identify_tenant_and_realm() {
        let tenant = TenantName::parse("acme").unwrap();
        let realm = RealmName::parse("main").unwrap();
        let public = Url::parse("https://auth.example.com:8443/").unwrap();
        assert_eq!(
            TenantResolution::Path.issuer(&public, &tenant, &realm),
            "https://auth.example.com:8443/t/acme/realms/main"
        );
        assert_eq!(
            host_mode().issuer(&public, &tenant, &realm),
            "https://acme.auth.example.com:8443/realms/main"
        );
    }
}
