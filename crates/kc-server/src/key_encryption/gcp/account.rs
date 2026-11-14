//! Access tokens for a service account's key: a JWT it signs, exchanged at its `token_uri`
//! (RFC 7523).

use std::path::Path;
use std::sync::Arc;

use async_trait::async_trait;
use chrono::{DateTime, TimeDelta, Utc};
use kc_crypto::{JwsHeader, SigningKey, Zeroizing, pkcs8_from_pem, sign};
use kc_model::{KeyAlgorithm, SaturatingTime, Secret};
use serde::{Deserialize, Serialize};
use url::Url;

use super::failure::{self, Failure};
use super::vocabulary::{
    ASSERTION, ASSERTION_SECS, GRANT_TYPE, JWT_BEARER, JWT_TYPE, SCOPE, SERVICE_ACCOUNT,
};
use crate::key_encryption::answer::answer;
use crate::key_encryption::tokens::{Token, TokenSource, token};

/// A service account's key, as the file Google gives holds it.
#[derive(Deserialize)]
struct KeyFile {
    #[serde(rename = "type")]
    kind: String,
    client_email: String,
    private_key_id: String,
    private_key: Secret,
    token_uri: Url,
}

/// The claims of an assertion.
#[derive(Serialize)]
struct Claims<'a> {
    iss: &'a str,
    scope: &'a str,
    aud: &'a str,
    iat: i64,
    exp: i64,
}

/// Exchanges assertions the service account's key signs for access tokens.
pub(super) struct ServiceAccount {
    client: reqwest::Client,
    email: String,
    token_uri: Url,
    key: Arc<SigningKey>,
}

impl ServiceAccount {
    /// The service account whose key `file` holds.
    pub(super) async fn read(file: &Path, client: reqwest::Client) -> Result<Self, Failure> {
        let unreadable =
            |reason: String| Failure::Rejected(format!("{}: {reason}", file.display()));
        let text = Zeroizing::new(
            tokio::fs::read_to_string(file)
                .await
                .map_err(|error| unreadable(error.to_string()))?,
        );
        let key_file: KeyFile =
            serde_json::from_str(&text).map_err(|error| unreadable(error.to_string()))?;
        if key_file.kind != SERVICE_ACCOUNT {
            return Err(unreadable(NOT_A_SERVICE_ACCOUNT.to_owned()));
        }
        let pkcs8 = Zeroizing::new(
            pkcs8_from_pem(key_file.private_key.expose())
                .map_err(|error| unreadable(error.to_string()))?,
        );
        let kid = key_file.private_key_id.clone();
        let key = tokio::task::spawn_blocking(move || {
            SigningKey::imported(kid, KeyAlgorithm::Rs256, &pkcs8)
        })
        .await
        .map_err(|error| unreadable(error.to_string()))?
        .map_err(|error| unreadable(error.to_string()))?;
        Ok(Self {
            client,
            email: key_file.client_email,
            token_uri: key_file.token_uri,
            key: Arc::new(key),
        })
    }
}

/// The assertion `key` signs for `email` at `token_uri`, issued at `now`.
fn assertion(
    key: &SigningKey,
    email: &str,
    token_uri: &Url,
    now: DateTime<Utc>,
) -> Result<String, Failure> {
    let claims = Claims {
        iss: email,
        scope: SCOPE,
        aud: token_uri.as_str(),
        iat: now.timestamp(),
        exp: now
            .saturating_add(TimeDelta::seconds(ASSERTION_SECS))
            .timestamp(),
    };
    let payload =
        serde_json::to_vec(&claims).map_err(|error| Failure::Rejected(error.to_string()))?;
    sign(&JwsHeader::for_key(key).with_typ(JWT_TYPE), &payload, key)
        .map_err(|error| Failure::Rejected(error.to_string()))
}

#[async_trait]
impl TokenSource for ServiceAccount {
    async fn fetch(&self, now: DateTime<Utc>) -> Result<Token, Failure> {
        let key = Arc::clone(&self.key);
        let email = self.email.clone();
        let token_uri = self.token_uri.clone();
        let signed = tokio::task::spawn_blocking(move || assertion(&key, &email, &token_uri, now))
            .await
            .map_err(|error| Failure::Rejected(error.to_string()))??;
        let form = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs([(GRANT_TYPE, JWT_BEARER), (ASSERTION, signed.as_str())])
            .finish();
        let request = self
            .client
            .post(self.token_uri.clone())
            .header(
                reqwest::header::CONTENT_TYPE,
                kc_media::MediaType::FormUrlEncoded.as_str(),
            )
            .body(form);
        token(&answer(request).await?, failure::of)
    }
}

const NOT_A_SERVICE_ACCOUNT: &str = "the key file is not a service account's";

#[cfg(test)]
mod tests {
    use chrono::TimeZone;
    use kc_crypto::{UnverifiedJws, generate_key};
    use kc_model::{RealmId, RealmKeyId, TenantContext, TenantId};
    use serde_json::Value;

    use super::*;

    #[test]
    fn assertions_are_signed_jwts_for_the_token_endpoint() {
        let realm = TenantContext::new(TenantId::generate()).realm(RealmId::generate());
        let realm_key = generate_key(
            RealmKeyId::generate(),
            realm,
            KeyAlgorithm::Rs256,
            Utc::now(),
        )
        .unwrap();
        let key = SigningKey::load(&realm_key).unwrap();
        let token_uri = Url::parse("https://oauth2.googleapis.com/token").unwrap();
        let now = Utc.with_ymd_and_hms(2026, 11, 6, 12, 0, 0).unwrap();
        let signed = assertion(
            &key,
            "kek@acme-iam.iam.gserviceaccount.com",
            &token_uri,
            now,
        )
        .ok()
        .unwrap();
        let jws = UnverifiedJws::parse(&signed).unwrap();
        assert_eq!(jws.header().typ.as_deref(), Some(JWT_TYPE));
        assert_eq!(jws.header().kid.as_deref(), Some(key.kid()));
        let claims: Value = serde_json::from_slice(&jws.verify(&key).unwrap()).unwrap();
        assert_eq!(claims["iss"], "kek@acme-iam.iam.gserviceaccount.com");
        assert_eq!(claims["aud"], "https://oauth2.googleapis.com/token");
        assert_eq!(claims["scope"], SCOPE);
        assert_eq!(
            claims["exp"].as_i64(),
            Some(now.timestamp() + ASSERTION_SECS)
        );
    }
}
