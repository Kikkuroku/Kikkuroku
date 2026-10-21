use std::fmt;

use async_trait::async_trait;
use data_encoding::BASE64;
use kc_model::{ClientIdentifier, Secret};
use kc_oidc::vocabulary::{scheme, separator};
use url::Url;
use url::form_urlencoded::byte_serialize;

use crate::error::{BrokerError, BrokerResult};
use crate::vocabulary::SUCCESS_STATUSES;

/// A request to a provider's back channel; every answer is expected as JSON.
#[derive(Clone, PartialEq, Eq)]
pub enum HttpRequest {
    Get {
        url: Url,
        /// The `Authorization` header.
        authorization: Option<Secret>,
    },
    /// `form` as `application/x-www-form-urlencoded`.
    PostForm {
        url: Url,
        authorization: Option<Secret>,
        form: Vec<(String, String)>,
    },
}

impl HttpRequest {
    pub fn url(&self) -> &Url {
        match self {
            Self::Get { url, .. } | Self::PostForm { url, .. } => url,
        }
    }
}

/// Form values can hold client secrets, so only the URL is shown.
impl fmt::Debug for HttpRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let method = match self {
            Self::Get { .. } => "Get",
            Self::PostForm { .. } => "PostForm",
        };
        f.debug_struct(method)
            .field("url", &self.url().as_str())
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpResponse {
    pub status: u16,
    pub body: Vec<u8>,
}

impl HttpResponse {
    pub fn is_success(&self) -> bool {
        SUCCESS_STATUSES.contains(&self.status)
    }
}

/// Sends requests to identity providers. Implementations bound time and size and do not follow
/// redirects.
#[async_trait]
pub trait HttpClient: Send + Sync {
    /// The answer, whatever its status; `Unavailable` when none arrives.
    async fn send(&self, request: HttpRequest) -> BrokerResult<HttpResponse>;
}

/// For deployments without outbound HTTP: brokering is unavailable.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoHttp;

#[async_trait]
impl HttpClient for NoHttp {
    async fn send(&self, _: HttpRequest) -> BrokerResult<HttpResponse> {
        Err(BrokerError::unavailable("outbound HTTP is disabled"))
    }
}

/// `Basic` credentials; both parts are form-urlencoded first (RFC 6749 section 2.3.1).
pub(crate) fn basic(client_id: &ClientIdentifier, secret: &Secret) -> Secret {
    let encode = |value: &str| byte_serialize(value.as_bytes()).collect::<String>();
    let credentials = [
        encode(client_id.as_str()),
        separator::BASIC_CREDENTIALS.to_string(),
        encode(secret.expose()),
    ]
    .concat();
    authorization(scheme::BASIC, &BASE64.encode(credentials.as_bytes()))
}

pub(crate) fn bearer(token: &Secret) -> Secret {
    authorization(scheme::BEARER, token.expose())
}

fn authorization(scheme: &str, credentials: &str) -> Secret {
    Secret::new([scheme, &separator::SCHEME.to_string(), credentials].concat())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn basic_credentials_are_form_encoded_first() {
        let header = basic(&"a+b".parse().unwrap(), &Secret::new("p:s s"));
        let encoded = header.expose().strip_prefix("Basic ").unwrap();
        assert_eq!(BASE64.decode(encoded.as_bytes()).unwrap(), b"a%2Bb:p%3As+s");
    }

    #[test]
    fn requests_do_not_show_their_form() {
        let request = HttpRequest::PostForm {
            url: Url::parse("https://idp.example/token").unwrap(),
            authorization: None,
            form: vec![("client_secret".to_owned(), "hunter2".to_owned())],
        };
        assert!(!format!("{request:?}").contains("hunter2"));
    }
}
