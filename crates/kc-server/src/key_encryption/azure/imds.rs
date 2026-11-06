//! Access tokens of the instance metadata service for a managed identity.

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use url::Url;

use super::failure::{self, Failure};
use super::vocabulary::{
    API_VERSION_PARAMETER, CLIENT_ID, IMDS_API_VERSION, IMDS_TOKEN, METADATA_HEADER,
    METADATA_VALUE, RESOURCE,
};
use crate::config::AzureName;
use crate::key_encryption::answer::answer;
use crate::key_encryption::tokens::{Token, TokenSource, token};

/// The tokens of a managed identity for a resource.
pub(super) struct ManagedIdentity {
    client: reqwest::Client,
    token: Url,
}

impl ManagedIdentity {
    /// The tokens for `resource` of the system-assigned identity, or the user-assigned one of
    /// `client_id`, the metadata service at `endpoint` gives.
    pub(super) fn new(
        client: reqwest::Client,
        endpoint: &Url,
        resource: &str,
        client_id: Option<&AzureName>,
    ) -> Result<Self, Failure> {
        let mut token = endpoint
            .join(IMDS_TOKEN)
            .map_err(|error| Failure::Rejected(error.to_string()))?;
        token
            .query_pairs_mut()
            .append_pair(API_VERSION_PARAMETER, IMDS_API_VERSION)
            .append_pair(RESOURCE, resource)
            .extend_pairs(client_id.map(|id| (CLIENT_ID, id.as_str())));
        Ok(Self { client, token })
    }
}

#[async_trait]
impl TokenSource for ManagedIdentity {
    async fn fetch(&self, _: DateTime<Utc>) -> Result<Token, Failure> {
        let request = self
            .client
            .get(self.token.clone())
            .header(METADATA_HEADER, METADATA_VALUE);
        token(&answer(request).await?, failure::of)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens_are_asked_for_the_vault_s_resource_and_identity() {
        let endpoint = Url::parse("http://169.254.169.254/").unwrap();
        let client_id = AzureName::try_from("0b1c2d3e".to_owned()).unwrap();
        let identity = ManagedIdentity::new(
            reqwest::Client::new(),
            &endpoint,
            "https://vault.azure.net",
            Some(&client_id),
        )
        .ok()
        .unwrap();
        assert_eq!(
            identity.token.as_str(),
            "http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01\
             &resource=https%3A%2F%2Fvault.azure.net&client_id=0b1c2d3e"
        );
    }
}
