//! Access tokens of the metadata server of an instance or pod.

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use url::Url;

use super::failure::{self, Failure};
use super::vocabulary::{GOOGLE, METADATA_FLAVOR, METADATA_TOKEN};
use crate::key_encryption::answer::answer;
use crate::key_encryption::tokens::{Token, TokenSource, token};

/// The token of the instance's or pod's service account the metadata server at its endpoint
/// gives.
pub(super) struct Metadata {
    client: reqwest::Client,
    token: Url,
}

impl Metadata {
    pub(super) fn new(client: reqwest::Client, endpoint: &Url) -> Result<Self, Failure> {
        let token = endpoint
            .join(METADATA_TOKEN)
            .map_err(|error| Failure::Rejected(error.to_string()))?;
        Ok(Self { client, token })
    }
}

#[async_trait]
impl TokenSource for Metadata {
    async fn fetch(&self, _: DateTime<Utc>) -> Result<Token, Failure> {
        let request = self
            .client
            .get(self.token.clone())
            .header(METADATA_FLAVOR, GOOGLE);
        token(&answer(request).await?, failure::of)
    }
}
