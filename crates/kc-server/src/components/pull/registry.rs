use std::fmt;
use std::time::Duration;

use kc_crypto::{base64, sha256_hex};
use reqwest::header::{ACCEPT, AUTHORIZATION, WWW_AUTHENTICATE};
use reqwest::redirect::Policy;
use reqwest::{Client, Response, StatusCode};
use serde::Deserialize;
use url::Url;

use super::challenge::Challenge;
use super::reference::{ComponentReference, digest_hex};

const HTTPS: &str = "https";
const HTTP: &str = "http";
const MANIFEST_TYPES: &str = "application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json";
const INDEX_TYPES: [&str; 2] = [
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
];
const WASM_LAYER: &str = "application/wasm";
const BEARER: &str = "Bearer ";
const BASIC: &str = "Basic ";
const CREDENTIALS_SEPARATOR: &str = ":";
const SERVICE: &str = "service";
const SCOPE: &str = "scope";
const PULL_SCOPE: (&str, &str) = ("repository:", ":pull");
const USER_AGENT: &str = concat!("kikkuroku/", env!("CARGO_PKG_VERSION"));
/// How long one request to a registry may take.
const TIMEOUT: Duration = Duration::from_secs(30);
const REDIRECTS: usize = 5;
/// The largest manifest or token answer read.
const DOCUMENT_BYTES: usize = 1 << 20;

/// Why a component could not be pulled; a transient failure may pass on a later attempt.
#[derive(Debug)]
pub(super) struct PullError {
    transient: bool,
    message: String,
}

impl PullError {
    fn permanent(message: impl Into<String>) -> Self {
        Self {
            transient: false,
            message: message.into(),
        }
    }

    fn transient(message: impl Into<String>) -> Self {
        Self {
            transient: true,
            message: message.into(),
        }
    }

    pub(super) fn is_transient(&self) -> bool {
        self.transient
    }
}

impl fmt::Display for PullError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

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

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Manifest {
    media_type: Option<String>,
    #[serde(default)]
    layers: Vec<Descriptor>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Descriptor {
    media_type: String,
    digest: String,
    size: u64,
}

#[derive(Deserialize)]
struct Token {
    token: Option<String>,
    access_token: Option<String>,
}

impl<'a> Registry<'a> {
    pub(super) fn new(
        insecure: bool,
        credentials: Option<Credentials<'a>>,
    ) -> Result<Self, PullError> {
        let scheme = if insecure { HTTP } else { HTTPS };
        let client = Client::builder()
            .timeout(TIMEOUT)
            .user_agent(USER_AGENT)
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
        let base = format!(
            "{}://{}/v2/{}",
            self.scheme,
            reference.registry(),
            reference.repository()
        );
        let (response, authorization) = self
            .authorized(
                &format!("{base}/manifests/{}", reference.digest()),
                reference,
            )
            .await?;
        let manifest = read(response, DOCUMENT_BYTES).await?;
        verified(&manifest, reference.digest(), "the manifest")?;
        let layer = wasm_layer(&manifest)?;
        if usize::try_from(layer.size).map_or(true, |size| size > limit) {
            return Err(PullError::permanent(format!(
                "the component has {} bytes, more than {limit}",
                layer.size
            )));
        }
        let blob = self
            .get(
                &format!("{base}/blobs/{}", layer.digest),
                None,
                authorization.as_deref(),
            )
            .await?;
        let bytes = read(answered(blob)?, limit).await?;
        verified(&bytes, &layer.digest, "the component")?;
        Ok(bytes)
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

    async fn authorization(
        &self,
        challenge: Challenge,
        reference: &ComponentReference,
    ) -> Result<String, PullError> {
        match challenge {
            Challenge::Basic => self
                .basic()
                .ok_or_else(|| PullError::permanent("the registry asks for credentials")),
            Challenge::Bearer {
                realm,
                service,
                scope,
            } => {
                let mut url = Url::parse(&realm)
                    .ok()
                    .filter(|url| url.scheme() == self.scheme)
                    .ok_or_else(|| {
                        PullError::permanent(format!(
                            "the registry's token endpoint {realm} is no {} URL",
                            self.scheme
                        ))
                    })?;
                let scope = scope.unwrap_or_else(|| {
                    [PULL_SCOPE.0, reference.repository(), PULL_SCOPE.1].concat()
                });
                url.query_pairs_mut()
                    .extend_pairs(service.map(|service| (SERVICE, service)))
                    .append_pair(SCOPE, &scope);
                let basic = self.basic();
                let response = self.get(url.as_str(), None, basic.as_deref()).await?;
                let token: Token =
                    serde_json::from_slice(&read(answered(response)?, DOCUMENT_BYTES).await?)
                        .map_err(|error| {
                            PullError::permanent(format!("the registry's token: {error}"))
                        })?;
                token
                    .token
                    .or(token.access_token)
                    .map(|token| [BEARER, &token].concat())
                    .ok_or_else(|| PullError::permanent("the registry gave no token"))
            }
        }
    }

    fn basic(&self) -> Option<String> {
        self.credentials.map(|credentials| {
            let pair = [
                credentials.username,
                CREDENTIALS_SEPARATOR,
                credentials.password,
            ]
            .concat();
            [BASIC, &base64(pair.as_bytes())].concat()
        })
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
async fn read(mut response: Response, limit: usize) -> Result<Vec<u8>, PullError> {
    let mut body = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|error| PullError::transient(error.without_url().to_string()))?
    {
        if body.len().saturating_add(chunk.len()) > limit {
            return Err(PullError::permanent(format!(
                "the registry answered more than {limit} bytes"
            )));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

fn verified(content: &[u8], digest: &str, what: &str) -> Result<(), PullError> {
    if digest_hex(digest) == Some(sha256_hex(content).as_str()) {
        Ok(())
    } else {
        Err(PullError::permanent(format!(
            "{what} does not match its digest {digest}"
        )))
    }
}

/// The one `application/wasm` layer of an image manifest.
fn wasm_layer(manifest: &[u8]) -> Result<Descriptor, PullError> {
    let manifest: Manifest = serde_json::from_slice(manifest)
        .map_err(|error| PullError::permanent(format!("the manifest: {error}")))?;
    if manifest
        .media_type
        .as_deref()
        .is_some_and(|media_type| INDEX_TYPES.contains(&media_type))
    {
        return Err(PullError::permanent(
            "the reference names an index; pin the digest of the component's manifest",
        ));
    }
    let mut layers = manifest
        .layers
        .into_iter()
        .filter(|layer| layer.media_type == WASM_LAYER);
    match (layers.next(), layers.next()) {
        (Some(layer), None) => Ok(layer),
        _ => Err(PullError::permanent(format!(
            "the manifest holds no single {WASM_LAYER} layer"
        ))),
    }
}
