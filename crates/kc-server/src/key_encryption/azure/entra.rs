//! Access tokens of Microsoft Entra ID for an application: its client secret, or a federated
//! token as its client assertion (workload identity).

use std::path::PathBuf;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use kc_crypto::Zeroizing;
use kc_model::Secret;
use url::Url;

use super::failure::{self, Failure};
use super::vocabulary::{
    CLIENT_ASSERTION, CLIENT_ASSERTION_TYPE, CLIENT_CREDENTIALS, CLIENT_ID, CLIENT_SECRET,
    GRANT_TYPE, JWT_BEARER, SCOPE, TOKEN_PATH,
};
use crate::config::AzureName;
use crate::key_encryption::answer::answer;
use crate::key_encryption::tokens::{Token, TokenSource, token};

/// How the application proves who it is.
pub(super) enum Proof {
    Secret(Secret),
    /// A federated token, read from the file for every request.
    FederatedToken(PathBuf),
}

/// The tokens Entra ID gives the application for `scope`.
pub(super) struct Application {
    client: reqwest::Client,
    token_endpoint: Url,
    client_id: AzureName,
    scope: String,
    proof: Proof,
}

impl Application {
    pub(super) fn new(
        client: reqwest::Client,
        authority: &Url,
        tenant: &AzureName,
        client_id: AzureName,
        scope: String,
        proof: Proof,
    ) -> Result<Self, Failure> {
        let token_endpoint = authority
            .join(&format!("{tenant}/{TOKEN_PATH}"))
            .map_err(|error| Failure::Rejected(error.to_string()))?;
        Ok(Self {
            client,
            token_endpoint,
            client_id,
            scope,
            proof,
        })
    }
}

#[async_trait]
impl TokenSource for Application {
    async fn fetch(&self, _: DateTime<Utc>) -> Result<Token, Failure> {
        let federated = match &self.proof {
            Proof::FederatedToken(file) => Some(Zeroizing::new(
                tokio::fs::read_to_string(file)
                    .await
                    .map_err(|error| Failure::Rejected(format!("{}: {error}", file.display())))?,
            )),
            Proof::Secret(_) => None,
        };
        let proof: Vec<(&str, &str)> = match (&self.proof, &federated) {
            (Proof::Secret(secret), _) => vec![(CLIENT_SECRET, secret.expose())],
            (Proof::FederatedToken(_), token) => vec![
                (CLIENT_ASSERTION_TYPE, JWT_BEARER),
                (
                    CLIENT_ASSERTION,
                    token.as_deref().map_or("", |token| token.trim()),
                ),
            ],
        };
        let form = Zeroizing::new(
            url::form_urlencoded::Serializer::new(String::new())
                .extend_pairs([
                    (GRANT_TYPE, CLIENT_CREDENTIALS),
                    (CLIENT_ID, self.client_id.as_str()),
                    (SCOPE, self.scope.as_str()),
                ])
                .extend_pairs(proof)
                .finish(),
        );
        let request = self
            .client
            .post(self.token_endpoint.clone())
            .header(
                reqwest::header::CONTENT_TYPE,
                kc_media::MediaType::FormUrlEncoded.as_str(),
            )
            .body(form.to_string());
        token(&answer(request).await?, failure::of)
    }
}
