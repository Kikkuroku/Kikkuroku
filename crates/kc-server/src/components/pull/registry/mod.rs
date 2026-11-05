//! A client of an OCI registry, pulling a component's manifest and layer.

mod auth;

use std::time::Duration;

use reqwest::header::{ACCEPT, AUTHORIZATION, WWW_AUTHENTICATE};
use reqwest::redirect::Policy;
use reqwest::{Client, Response, StatusCode};

use super::challenge::Challenge;
use super::error::PullError;
use super::manifest::{verified, wasm_layer};
use super::reference::ComponentReference;
use super::vocabulary::{
    API_VERSION, BLOBS, HTTP, HTTPS, MANIFEST_TYPES, MANIFESTS, PATH_SEPARATOR, SCHEME_SEPARATOR,
};
use crate::outbound::{self, BodyError, limited_body};

/// How long one request to a registry may take.
const TIMEOUT: Duration = Duration::from_secs(30);
const REDIRECTS: usize = 5;
/// The largest manifest or token answer read.
const DOCUMENT_BYTES: usize = 1 << 20;

/// A user and password for a registry.
#[derive(Clone, Copy)]
pub(super) struct Credentials<'a> {
    pub(super) username: &'a str,
    pub(super) password: &'a str,
}

/// A registry pulled from over `https`, or `http` when it is insecure; redirects (to the
/// storage of blobs) are followed only to the same scheme.
pub(super) struct Registry<'a> {
    client: Client,
    scheme: &'static str,
    credentials: Option<Credentials<'a>>,
}

impl<'a> Registry<'a> {
    pub(super) fn new(
        insecure: bool,
        credentials: Option<Credentials<'a>>,
    ) -> Result<Self, PullError> {
        let scheme = if insecure { HTTP } else { HTTPS };
        let client = outbound::builder(TIMEOUT)
            .redirect(Policy::custom(move |attempt| {
                if attempt.previous().len() >= REDIRECTS || attempt.url().scheme() != scheme {
                    attempt.stop()
                } else {
                    attempt.follow()
                }
            }))
            .build()
            .map_err(|error| PullError::permanent(error.to_string()))?;
        Ok(Self {
            client,
            scheme,
            credentials,
        })
    }

    /// The component `reference` names: the manifest fetched by its digest, and its one
    /// `application/wasm` layer, at most `limit` bytes, checked against the layer's digest.
    pub(super) async fn pull(
        &self,
        reference: &ComponentReference,
        limit: usize,
    ) -> Result<Vec<u8>, PullError> {
        let manifest_url = self.endpoint(reference, MANIFESTS, reference.digest());
        let (response, authorization) = self.authorized(&manifest_url, reference).await?;
        let manifest = read(response, DOCUMENT_BYTES).await?;
        verified(&manifest, reference.digest(), "the manifest")?;
        let layer = wasm_layer(&manifest)?;
        if usize::try_from(layer.size).map_or(true, |size| size > limit) {
            return Err(PullError::permanent(format!(
                "the component has {} bytes, more than {limit}",
                layer.size
            )));
        }
        let blob_url = self.endpoint(reference, BLOBS, &layer.digest);
        let blob = self.get(&blob_url, None, authorization.as_deref()).await?;
        let bytes = read(answered(blob)?, limit).await?;
        verified(&bytes, &layer.digest, "the component")?;
        Ok(bytes)
    }

    /// `{scheme}://{registry}/v2/{repository}/{kind}/{digest}`.
    fn endpoint(&self, reference: &ComponentReference, kind: &str, digest: &str) -> String {
        [
            self.scheme,
            SCHEME_SEPARATOR,
            reference.registry(),
            PATH_SEPARATOR,
            API_VERSION,
            PATH_SEPARATOR,
            reference.repository(),
            PATH_SEPARATOR,
            kind,
            PATH_SEPARATOR,
            digest,
        ]
        .concat()
    }

    /// `url` fetched as a manifest, answering the registry's challenge once: the answer and the
    /// authorization it took.
    async fn authorized(
        &self,
        url: &str,
        reference: &ComponentReference,
    ) -> Result<(Response, Option<String>), PullError> {
        let response = self.get(url, Some(MANIFEST_TYPES), None).await?;
        if response.status() != StatusCode::UNAUTHORIZED {
            return Ok((answered(response)?, None));
        }
        let challenge = response
            .headers()
            .get(WWW_AUTHENTICATE)
            .and_then(|value| value.to_str().ok())
            .and_then(Challenge::parse)
            .ok_or_else(|| PullError::permanent("the registry refused without a challenge"))?;
        let authorization = self.authorization(challenge, reference).await?;
        let response = self
            .get(url, Some(MANIFEST_TYPES), Some(&authorization))
            .await?;
        Ok((answered(response)?, Some(authorization)))
    }

    async fn get(
        &self,
        url: &str,
        accept: Option<&str>,
        authorization: Option<&str>,
    ) -> Result<Response, PullError> {
        let request = self.client.get(url);
        let request = match accept {
            Some(accept) => request.header(ACCEPT, accept),
            None => request,
        };
        let request = match authorization {
            Some(authorization) => request.header(AUTHORIZATION, authorization),
            None => request,
        };
        request
            .send()
            .await
            .map_err(|error| PullError::transient(error.without_url().to_string()))
    }
}

/// `response` when it succeeded; a refusal is permanent, an overloaded or failing registry
/// transient.
fn answered(response: Response) -> Result<Response, PullError> {
    let status = response.status();
    if status.is_success() {
        Ok(response)
    } else if status == StatusCode::TOO_MANY_REQUESTS || status.is_server_error() {
        Err(PullError::transient(format!(
            "the registry answered {status}"
        )))
    } else {
        Err(PullError::permanent(format!(
            "the registry answered {status}"
        )))
    }
}

/// The body of `response`, refused once it grows past `limit` bytes.
async fn read(response: Response, limit: usize) -> Result<Vec<u8>, PullError> {
    limited_body(response, limit)
        .await
        .map_err(|error| match error {
            BodyError::Transport(error) => PullError::transient(error.without_url().to_string()),
            BodyError::TooLarge => {
                PullError::permanent(format!("the registry answered more than {limit} bytes"))
            }
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    const DIGEST: &str = "sha256:0000000000000000000000000000000000000000000000000000000000000000";

    fn response(status: u16) -> Response {
        Response::from(
            axum::http::Response::builder()
                .status(status)
                .body(Vec::<u8>::new())
                .unwrap(),
        )
    }

    #[test]
    fn endpoints_follow_the_distribution_api() {
        let reference: ComponentReference = format!("ghcr.io/acme/x@{DIGEST}").parse().unwrap();
        let registry = Registry::new(false, None).unwrap();
        assert_eq!(
            registry.endpoint(&reference, MANIFESTS, reference.digest()),
            format!("https://ghcr.io/v2/acme/x/manifests/{DIGEST}")
        );
        let insecure = Registry::new(true, None).unwrap();
        assert!(
            insecure
                .endpoint(&reference, BLOBS, DIGEST)
                .starts_with("http://ghcr.io/v2/")
        );
    }

    #[test]
    fn overloaded_or_failing_registries_are_transient_refusals_are_not() {
        assert!(answered(response(200)).is_ok());
        for transient in [429, 500, 503] {
            assert!(
                answered(response(transient)).unwrap_err().is_transient(),
                "{transient}"
            );
        }
        for permanent in [400, 403, 404] {
            assert!(
                !answered(response(permanent)).unwrap_err().is_transient(),
                "{permanent}"
            );
        }
    }
}
