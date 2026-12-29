//! The cookies of a realm's pages: what they are called and where they live.

use axum::http::header::COOKIE;
use axum::http::{HeaderMap, HeaderValue};
use cookie::{Cookie, CookieBuilder, SameSite};
use kc_login::{Cookies, Identity};
use kc_model::{Locale, RealmName, Secret, Timestamp};
use url::Url;

use crate::paths::separator;

mod name {
    /// The secret binding authentication sessions to the browser.
    pub(super) const BINDING: &str = "KC_BINDING";
    /// The signed single sign-on identity.
    pub(super) const IDENTITY: &str = "KC_IDENTITY";
    /// The signed authorization request a login restarts from.
    pub(super) const RESTART: &str = "KC_RESTART";
    /// The locale the user picked on the realm's pages.
    pub(super) const LOCALE: &str = "KC_LOCALE";
}

/// Cookie name prefixes browsers enforce.
mod prefix {
    /// Secure, set by the host itself (no `Domain`) on `/`.
    pub(super) const HOST: &str = "__Host-";
    pub(super) const SECURE: &str = "__Secure-";
}

/// Between the name of a host-wide cookie and the realm it belongs to.
const REALM_SEPARATOR: &str = "-";
const HTTPS: &str = "https";

/// What a realm's cookies are called and where they live.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum CookieScope {
    /// The tenant has the HTTPS host to itself: `__Host-` cookies on `/`, named after the realm
    /// so that the tenant's realms keep theirs apart.
    Host { realm: RealmName },
    /// A host shared with other tenants, or plain HTTP: cookies on the realm's path, `__Secure-`
    /// over HTTPS.
    Path { path: String, secure: bool },
}

impl CookieScope {
    /// The scope of `realm`, served at `issuer`; `own_host` when its tenant shares the host
    /// with no other tenant.
    pub(super) fn of(issuer: &str, own_host: bool, realm: &RealmName) -> Self {
        let url = Url::parse(issuer).ok();
        let secure = url.as_ref().is_some_and(|url| url.scheme() == HTTPS);
        match url {
            Some(_) if own_host && secure => Self::Host {
                realm: realm.clone(),
            },
            url => Self::Path {
                path: url.map_or_else(
                    || separator::PATH.to_owned(),
                    |url| [url.path(), separator::PATH].concat(),
                ),
                secure,
            },
        }
    }

    /// The scope of a realm whose issuer is `issuer`, for a request that reached it below
    /// `path` on a host its tenant shares with others, whatever hosts the tenant owns.
    pub(super) fn shared(issuer: &str, path: &str) -> Self {
        Self::Path {
            path: [path, separator::PATH].concat(),
            secure: Url::parse(issuer).is_ok_and(|url| url.scheme() == HTTPS),
        }
    }

    fn name(&self, base: &str) -> String {
        match self {
            Self::Host { realm } => [prefix::HOST, base, REALM_SEPARATOR, realm.as_str()].concat(),
            Self::Path { secure: true, .. } => [prefix::SECURE, base].concat(),
            Self::Path { secure: false, .. } => base.to_owned(),
        }
    }

    fn cookie(&self, base: &str, value: String) -> CookieBuilder<'static> {
        let (path, secure) = match self {
            Self::Host { .. } => (separator::PATH.to_owned(), true),
            Self::Path { path, secure } => (path.clone(), *secure),
        };
        Cookie::build((self.name(base), value))
            .path(path)
            .http_only(true)
            .secure(secure)
            .same_site(SameSite::Lax)
    }

    /// The realm's cookies the browser sent.
    pub(super) fn read(&self, headers: &HeaderMap) -> BrowserCookies {
        let cookies: Vec<Cookie<'_>> = headers
            .get_all(COOKIE)
            .iter()
            .filter_map(|value| value.to_str().ok())
            .flat_map(Cookie::split_parse)
            .filter_map(Result::ok)
            .collect();
        let value = |base: &str| {
            let name = self.name(base);
            cookies
                .iter()
                .find(|cookie| cookie.name() == name)
                .map(|cookie| cookie.value().to_owned())
        };
        BrowserCookies {
            binding: value(name::BINDING).map(Secret::new),
            identity: value(name::IDENTITY),
            restart: value(name::RESTART),
            locale: value(name::LOCALE).and_then(|tag| Locale::parse(&tag).ok()),
        }
    }

    /// The `Set-Cookie` values of `cookies` at `now`.
    pub(super) fn set(&self, cookies: &Cookies, now: Timestamp) -> Vec<HeaderValue> {
        let binding = cookies
            .binding
            .as_ref()
            .map(|secret| self.cookie(name::BINDING, secret.expose().to_owned()));
        let expiring = |base: &str, identity: &Identity| {
            let cookie = self.cookie(base, identity.value.clone());
            if identity.persistent {
                let max_age = identity
                    .expires_at
                    .signed_duration_since(now)
                    .whole_seconds()
                    .max(0);
                cookie.max_age(cookie::time::Duration::seconds(max_age))
            } else {
                cookie
            }
        };
        let identity = cookies
            .identity
            .as_ref()
            .map(|identity| expiring(name::IDENTITY, identity));
        let restart = cookies
            .restart
            .as_ref()
            .map(|restart| expiring(name::RESTART, restart));
        [binding, identity, restart]
            .into_iter()
            .flatten()
            .filter_map(header)
            .collect()
    }

    /// Remembers `locale`, picked by the user, for the browser's session.
    pub(super) fn locale(&self, locale: &Locale) -> Option<HeaderValue> {
        header(self.cookie(name::LOCALE, locale.to_string()))
    }

    /// Gives the browser `secret` as its binding secret.
    pub(super) fn binding(&self, secret: &Secret) -> Option<HeaderValue> {
        header(self.cookie(name::BINDING, secret.expose().to_owned()))
    }

    /// Removes the browser's identity cookie.
    pub(super) fn cleared_identity(&self) -> Option<HeaderValue> {
        header(
            self.cookie(name::IDENTITY, String::new())
                .max_age(cookie::time::Duration::ZERO),
        )
    }
}

fn header(cookie: CookieBuilder<'static>) -> Option<HeaderValue> {
    HeaderValue::from_str(&cookie.build().to_string()).ok()
}

/// The browser's cookies relevant to logins.
#[derive(Debug, Default)]
pub(super) struct BrowserCookies {
    pub(super) binding: Option<Secret>,
    pub(super) identity: Option<String>,
    pub(super) restart: Option<String>,
    pub(super) locale: Option<Locale>,
}

#[cfg(test)]
mod tests {
    use axum::http::header::COOKIE;
    use kc_model::{TimeDelta, Timestamp};

    use super::*;

    const HOST_ISSUER: &str = "https://acme.auth.example/realms/main";
    const PATH_ISSUER: &str = "https://auth.example/t/acme/realms/main";
    const PLAIN_ISSUER: &str = "http://localhost:8080/t/acme/realms/main";
    const REALM: &str = "main";
    const VALUE: &str = "value";
    const HOST_COOKIE: &str =
        "__Host-KC_IDENTITY-main=value; HttpOnly; SameSite=Lax; Secure; Path=/";
    const SECURE_COOKIE: &str =
        "__Secure-KC_IDENTITY=value; HttpOnly; SameSite=Lax; Secure; Path=/t/acme/realms/main/";
    const PLAIN_COOKIE: &str =
        "KC_IDENTITY=value; HttpOnly; SameSite=Lax; Path=/t/acme/realms/main/";
    const AN_HOUR: &str = "Max-Age=3600";
    const SENT: &str =
        "KC_IDENTITY=plain; __Host-KC_IDENTITY-other=other; __Host-KC_IDENTITY-main=own";
    const OWN: &str = "own";

    fn scope(issuer: &str, own_host: bool) -> CookieScope {
        CookieScope::of(issuer, own_host, &RealmName::parse(REALM).unwrap())
    }

    fn identity_cookie(scope: &CookieScope, persistent: bool) -> String {
        let now = Timestamp::now();
        let cookies = Cookies {
            identity: Some(Identity {
                value: VALUE.to_owned(),
                expires_at: now + TimeDelta::hours(1),
                persistent,
            }),
            ..Cookies::default()
        };
        scope.set(&cookies, now)[0].to_str().unwrap().to_owned()
    }

    #[test]
    fn own_https_hosts_get_host_cookies_per_realm() {
        let scope = scope(HOST_ISSUER, true);
        assert_eq!(identity_cookie(&scope, false), HOST_COOKIE);
    }

    #[test]
    fn shared_hosts_scope_cookies_to_the_realm_path() {
        assert_eq!(
            identity_cookie(&scope(PATH_ISSUER, false), false),
            SECURE_COOKIE
        );
        assert_eq!(
            identity_cookie(&scope(PLAIN_ISSUER, true), false),
            PLAIN_COOKIE,
            "host cookies need HTTPS"
        );
    }

    #[test]
    fn requests_on_a_shared_host_get_path_cookies_whatever_the_tenant_owns() {
        let scope = CookieScope::shared(HOST_ISSUER, "/t/acme/realms/main");
        assert_eq!(identity_cookie(&scope, false), SECURE_COOKIE);
    }

    #[test]
    fn remembered_identities_outlive_the_browser_session() {
        assert!(identity_cookie(&scope(HOST_ISSUER, true), true).contains(AN_HOUR));
    }

    #[test]
    fn only_the_scope_s_own_names_are_read() {
        let scope = scope(HOST_ISSUER, true);
        let headers = HeaderMap::from_iter([(COOKIE, HeaderValue::from_static(SENT))]);
        assert_eq!(scope.read(&headers).identity.as_deref(), Some(OWN));
    }
}
