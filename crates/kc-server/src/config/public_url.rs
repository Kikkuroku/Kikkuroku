use std::fmt;

use kc_model::ValidationError;
use kc_model::vocabulary::url_scheme;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use url::Url;

use crate::paths::separator;

const FIELD: &str = "public URL";
const LOCALHOST: &str = "localhost";
const ROOT_PATH: &str = "/";

/// The URL clients reach the server at, issuers derive from: `http` or `https`, a host, an
/// optional port and base path, no credentials, query or fragment. Written as `url` writes it.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(try_from = "String", into = "String")]
pub struct PublicUrl {
    secure: bool,
    host: String,
    port: Option<u16>,
    written: String,
}

impl PublicUrl {
    /// `http://localhost:<port>/`.
    pub fn localhost(port: u16) -> Self {
        Self::of(false, LOCALHOST.to_owned(), Some(port), ROOT_PATH)
    }

    pub fn parse(raw: &str) -> Result<Self, ValidationError> {
        let invalid = |reason: &'static str| ValidationError::malformed(FIELD, reason);
        let url = Url::parse(raw).map_err(|_| invalid("not a URL"))?;
        let secure = match url.scheme() {
            url_scheme::HTTPS => true,
            url_scheme::HTTP => false,
            _ => return Err(invalid("expected http or https")),
        };
        if !url.username().is_empty() || url.password().is_some() {
            return Err(invalid("credentials are not allowed"));
        }
        if url.query().is_some() || url.fragment().is_some() {
            return Err(invalid("a query or fragment is not allowed"));
        }
        let host = url.host_str().ok_or_else(|| invalid("no host"))?.to_owned();
        Ok(Self::of(secure, host, url.port(), url.path()))
    }

    fn of(secure: bool, host: String, port: Option<u16>, path: &str) -> Self {
        let scheme = if secure {
            url_scheme::HTTPS
        } else {
            url_scheme::HTTP
        };
        let port_part = port
            .map(|port| [separator::PORT.to_string(), port.to_string()].concat())
            .unwrap_or_default();
        let written = [scheme, separator::SCHEME, &host, &port_part, path].concat();
        Self {
            secure,
            host,
            port,
            written,
        }
    }

    pub fn as_str(&self) -> &str {
        &self.written
    }

    pub fn scheme(&self) -> &'static str {
        if self.secure {
            url_scheme::HTTPS
        } else {
            url_scheme::HTTP
        }
    }

    pub fn is_https(&self) -> bool {
        self.secure
    }

    /// The host as `url` writes it: IDNA-encoded, IPv6 addresses in brackets.
    pub fn host(&self) -> &str {
        &self.host
    }

    /// The port, unless it is the scheme's default.
    pub fn port(&self) -> Option<u16> {
        self.port
    }
}

impl TryFrom<String> for PublicUrl {
    type Error = ValidationError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(&value)
    }
}

impl From<PublicUrl> for String {
    fn from(value: PublicUrl) -> Self {
        value.written
    }
}

impl fmt::Display for PublicUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.written)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn it_is_written_as_url_writes_it() {
        for raw in [
            "https://auth.example.com:8443/",
            "https://auth.example.com",
            "http://localhost:8080/base/path",
            "http://[::1]:8080",
            "https://bücher.example/",
        ] {
            let url = Url::parse(raw).unwrap();
            let public = PublicUrl::parse(raw).unwrap();
            assert_eq!(public.as_str(), url.as_str());
            assert_eq!(Some(public.host()), url.host_str());
            assert_eq!(public.port(), url.port());
            assert_eq!(public.scheme(), url.scheme());
        }
        assert_eq!(
            PublicUrl::localhost(8080).as_str(),
            "http://localhost:8080/"
        );
    }

    #[test]
    fn only_plain_web_urls_are_public_urls() {
        for raw in [
            "ftp://example.com/",
            "https://user:pass@example.com/",
            "https://example.com/?a=b",
            "https://example.com/#top",
            "not a url",
        ] {
            assert!(PublicUrl::parse(raw).is_err(), "{raw}");
        }
    }
}
