//! Sending a request to a key service and reading its answer, within bounds.

use kc_crypto::Zeroizing;
use reqwest::StatusCode;

use super::failure::Failure;
use crate::outbound::{self, BodyError, limited_body};

/// The most bytes of an answer read.
const MAX_ANSWER_BYTES: usize = 64 * 1024;
const TOO_LARGE: &str = "the answer is too large";

/// An answer: its status and its body.
pub(super) struct Answer {
    pub(super) status: StatusCode,
    pub(super) body: Zeroizing<Vec<u8>>,
}

/// The answer to `request`; a service not reached or cut off is unavailable.
pub(super) async fn answer(request: reqwest::RequestBuilder) -> Result<Answer, Failure> {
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
