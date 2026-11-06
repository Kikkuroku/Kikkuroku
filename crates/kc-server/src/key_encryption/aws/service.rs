//! Requests to an AWS service at its endpoint, signed when keys are given.

use chrono::{DateTime, Utc};
use kc_crypto::Zeroizing;
use kc_model::Secret;
use reqwest::StatusCode;
use reqwest::header::HeaderValue;
use url::Url;

use super::credentials::Keys;
use super::failure::Failure;
use super::sigv4::{Scope, Signed, Signer, signature_headers};
use super::vocabulary::{
    AUTHORIZATION, ENDPOINT_DOMAIN, ENDPOINT_SCHEME, MAX_ANSWER_BYTES, POST, TOKEN_HEADER,
};
use crate::config::AwsRegion;
use crate::outbound::{self, BodyError, limited_body};

/// A service of a region, at its endpoint.
pub(super) struct Service {
    client: reqwest::Client,
    pub(super) endpoint: Url,
    region: AwsRegion,
    name: &'static str,
}

/// An answer: its status and its body.
pub(super) struct Answer {
    pub(super) status: StatusCode,
    pub(super) body: Zeroizing<Vec<u8>>,
}

impl Service {
    /// The service `name` of `region` at `endpoint`, by default `https://<name>.<region>.amazonaws.com`.
    pub(super) fn new(
        client: reqwest::Client,
        endpoint: Option<&Url>,
        region: &AwsRegion,
        name: &'static str,
    ) -> Result<Self, Failure> {
        let endpoint = match endpoint {
            Some(endpoint) => endpoint.clone(),
            None => default_endpoint(name, region)?,
        };
        Ok(Self {
            client,
            endpoint,
            region: region.clone(),
            name,
        })
    }

    /// The answer to posting `body` with `headers` (names in lower case), signed with `keys` as
    /// of `now` when given.
    pub(super) async fn post(
        &self,
        headers: &[(&str, &str)],
        body: Vec<u8>,
        keys: Option<&Keys>,
        now: DateTime<Utc>,
    ) -> Result<Answer, Failure> {
        let signature = keys.map(|keys| {
            let signer = Signer {
                access_key_id: keys.access_key_id.expose(),
                secret_access_key: keys.secret_access_key.expose(),
                session_token: keys.session_token.as_ref().map(Secret::expose),
            };
            let request = Signed {
                method: POST,
                url: &self.endpoint,
                headers,
                payload: &body,
            };
            let scope = Scope {
                region: self.region.as_str(),
                service: self.name,
            };
            signature_headers(request, signer, scope, now)
        });
        let request = headers
            .iter()
            .map(|(name, value)| (*name, HeaderValue::from_str(value)))
            .chain(signature.into_iter().flatten().map(|(name, value)| {
                let sensitive = matches!(name, AUTHORIZATION | TOKEN_HEADER);
                (name, sensitive_value(&value, sensitive))
            }))
            .try_fold(
                self.client.post(self.endpoint.clone()),
                |request, (name, value)| value.map(|value| request.header(name, value)),
            )
            .map_err(|_| Failure::Rejected(UNSENDABLE_HEADER.to_owned()))?
            .body(body);
        let response = outbound::traced(request)
            .send()
            .await
            .map_err(|error| Failure::Unavailable(error.to_string()))?;
        let status = response.status();
        let body = limited_body(response, MAX_ANSWER_BYTES)
            .await
            .map_err(|error| match error {
                BodyError::Transport(error) => Failure::Unavailable(error.to_string()),
                BodyError::TooLarge => Failure::Rejected(TOO_LARGE.to_owned()),
            })?;
        Ok(Answer {
            status,
            body: Zeroizing::new(body),
        })
    }
}

fn default_endpoint(name: &str, region: &AwsRegion) -> Result<Url, Failure> {
    Url::parse(&format!(
        "{ENDPOINT_SCHEME}{name}.{region}.{ENDPOINT_DOMAIN}/"
    ))
    .map_err(|error| Failure::Rejected(error.to_string()))
}

/// `value` as a header value, never logged when `sensitive`.
fn sensitive_value(
    value: &str,
    sensitive: bool,
) -> Result<HeaderValue, reqwest::header::InvalidHeaderValue> {
    HeaderValue::from_str(value).map(|mut value| {
        value.set_sensitive(sensitive);
        value
    })
}

const UNSENDABLE_HEADER: &str = "a header holds characters a header cannot";
const TOO_LARGE: &str = "the answer is too large";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn regions_have_default_endpoints() {
        let region = AwsRegion::try_from("eu-central-1".to_owned()).unwrap();
        assert_eq!(
            default_endpoint("kms", &region).unwrap().as_str(),
            "https://kms.eu-central-1.amazonaws.com/"
        );
    }

    #[test]
    fn signatures_and_tokens_are_never_logged() {
        assert!(
            sensitive_value("AWS4-HMAC-SHA256 Credential=AKID", true)
                .unwrap()
                .is_sensitive()
        );
        assert!(!sensitive_value("kms", false).unwrap().is_sensitive());
    }
}
