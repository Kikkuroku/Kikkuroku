//! Answering a registry's challenge: its token service, or the configured credentials.

use kc_crypto::base64;
use serde::Deserialize;
use url::Url;

use super::{DOCUMENT_BYTES, Registry, answered, read};
use crate::components::pull::challenge::Challenge;
use crate::components::pull::error::PullError;
use crate::components::pull::reference::ComponentReference;
use crate::components::pull::vocabulary::{
    BASIC, BEARER, CREDENTIALS_SEPARATOR, PULL_SCOPE, SCOPE, SERVICE,
};

#[derive(Deserialize)]
struct Token {
    token: Option<String>,
    access_token: Option<String>,
}

impl Registry<'_> {
    /// The `Authorization` that answers `challenge` for pulling `reference`.
    pub(super) async fn authorization(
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

    pub(super) fn basic(&self) -> Option<String> {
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
}
