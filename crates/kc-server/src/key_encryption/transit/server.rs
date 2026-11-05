//! The server a Transit key is on, and posting to its API.

use std::time::Duration;

use kc_crypto::Zeroizing;
use kc_model::Secret;
use reqwest::header::HeaderValue;
use serde::Serialize;
use serde::de::DeserializeOwned;
use url::Url;

use super::failure::Failure;
use super::vocabulary::{
    API_VERSION, HTTP, MAX_ANSWER_BYTES, NAMESPACE_HEADER, REASONS, TOKEN_HEADER,
};
use crate::config::{TransitConfig, TransitPath};
use crate::outbound::{self, BodyError, HTTPS, limited_body};

/// The server a Transit key is on.
pub(super) struct Server {
    client: reqwest::Client,
    pub(super) address: Url,
    namespace: Option<TransitPath>,
}

impl Server {
    pub(super) async fn new(config: &TransitConfig) -> Result<Self, Failure> {
        let address = &config.address;
        if !matches!(address.scheme(), HTTP | HTTPS) || address.cannot_be_a_base() {
            return Err(Failure::Rejected(NOT_HTTP.to_owned()));
        }
        if address.scheme() == HTTP {
            tracing::warn!(
                address = %address,
                "data keys travel to the Transit engine unencrypted: its address is not https"
            );
        }
        let roots = match &config.ca_file {
            Some(file) => {
                let pem = tokio::fs::read(file).await.map_err(|error| {
                    Failure::Rejected(format!("the CA file {}: {error}", file.display()))
                })?;
                reqwest::Certificate::from_pem_bundle(&pem).map_err(|error| {
                    Failure::Rejected(format!("the CA file {}: {error}", file.display()))
                })?
            }
            None => Vec::new(),
        };
        let client =
            outbound::client_trusting(Duration::from_secs(config.timeout_secs.get()), roots)
                .map_err(|error| Failure::Rejected(error.to_string()))?;
        Ok(Self {
            client,
            address: address.clone(),
            namespace: config.namespace.clone(),
        })
    }

    /// The address of the API's `segments`.
    pub(super) fn url<'a>(&self, segments: impl IntoIterator<Item = &'a str>) -> Url {
        let mut url = self.address.clone();
        if let Ok(mut path) = url.path_segments_mut() {
            path.pop_if_empty().push(API_VERSION).extend(segments);
        }
        url
    }

    /// The answer to posting `body` to `url` with `token`.
    pub(super) async fn post<T: DeserializeOwned>(
        &self,
        url: &Url,
        token: Option<&Secret>,
        body: &(impl Serialize + Sync),
    ) -> Result<T, Failure> {
        let request = self.client.post(url.clone()).json(body);
        let request = match token {
            Some(token) => request.header(TOKEN_HEADER, sensitive(token)?),
            None => request,
        };
        let request = match &self.namespace {
            Some(namespace) => request.header(NAMESPACE_HEADER, namespace.as_str()),
            None => request,
        };
        let response = outbound::traced(request)
            .send()
            .await
            .map_err(|error| Failure::Unavailable(error.to_string()))?;
        let status = response.status();
        let body = Zeroizing::new(limited_body(response, MAX_ANSWER_BYTES).await.map_err(
            |error| match error {
                BodyError::Transport(error) => Failure::Unavailable(error.to_string()),
                BodyError::TooLarge => Failure::Rejected(TOO_LARGE.to_owned()),
            },
        )?);
        if status.is_success() {
            serde_json::from_slice(&body)
                .map_err(|error| Failure::Rejected(format!("{UNREADABLE}: {error}")))
        } else {
            let reasons = serde_json::from_slice::<Errors>(&body)
                .map(|answer| answer.errors.join(REASONS))
                .unwrap_or_default();
            Err(Failure::of(status, format!("{status} {reasons}")))
        }
    }
}

/// `token` as a header value that is never logged.
fn sensitive(token: &Secret) -> Result<HeaderValue, Failure> {
    HeaderValue::from_str(token.expose())
        .map(|mut value| {
            value.set_sensitive(true);
            value
        })
        .map_err(|_| Failure::Rejected(UNSENDABLE_TOKEN.to_owned()))
}

const NOT_HTTP: &str = "the address is no http or https URL";
const TOO_LARGE: &str = "the answer is too large";
const UNREADABLE: &str = "the answer is unreadable";
const UNSENDABLE_TOKEN: &str = "the token holds characters a header cannot";

#[derive(serde::Deserialize)]
struct Errors {
    #[serde(default)]
    errors: Vec<String>,
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU64;
    use std::path::PathBuf;

    use super::*;
    use crate::config::TransitAuth;

    fn config(address: &str) -> TransitConfig {
        let path = |path: &str| TransitPath::try_from(path.to_owned()).unwrap();
        TransitConfig {
            address: Url::parse(address).unwrap(),
            mount: path("transit"),
            key: path("kikkuroku"),
            namespace: None,
            auth: TransitAuth::Token {
                token_file: PathBuf::from("/run/token"),
            },
            ca_file: None,
            timeout_secs: NonZeroU64::MIN,
        }
    }

    #[tokio::test]
    async fn addresses_are_http_urls_with_a_path() {
        for refused in ["ftp://openbao.example", "mailto:ops@example.com"] {
            assert!(matches!(
                Server::new(&config(refused)).await,
                Err(Failure::Rejected(_))
            ));
        }
        let server = Server::new(&config("https://openbao.example/base/"))
            .await
            .unwrap();
        assert_eq!(
            server.url(["transit", "encrypt", "kikkuroku"]).as_str(),
            "https://openbao.example/base/v1/transit/encrypt/kikkuroku"
        );
    }

    #[test]
    fn tokens_go_out_as_headers_that_are_never_logged() {
        let header = sensitive(&Secret::new("s.token")).unwrap();
        assert!(header.is_sensitive());
        assert!(matches!(
            sensitive(&Secret::new("line\nbreak")),
            Err(Failure::Rejected(_))
        ));
    }
}
