use std::fmt;

use serde::{Deserialize, Serialize};

use crate::ids::ClientId;
use crate::secret::{Secret, SecretHash};

/// Between the client's id and the secret of a registration access token.
const TOKEN_SEPARATOR: char = '.';

/// How a request to the registration endpoint is authorized; each way has its own registration
/// policies.
#[cfg_attr(feature = "openapi", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RegistrationAuth {
    /// Without a token.
    Anonymous,
    /// With an initial access token.
    Authenticated,
}

/// A client's own registration: what manages it and the policies that apply to it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientRegistration {
    /// The hash of the current registration access token's secret.
    pub token: SecretHash,
    /// How the client was registered.
    pub auth: RegistrationAuth,
}

/// A registration access token (RFC 7592) as a client presents it: `{client id}.{secret}`.
/// The client keeps only the secret's hash.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegistrationAccessToken {
    pub client: ClientId,
    pub secret: Secret,
}

impl RegistrationAccessToken {
    /// `None` unless `raw` is a client id, the separator and a secret.
    pub fn parse(raw: &str) -> Option<Self> {
        let (client, secret) = raw.split_once(TOKEN_SEPARATOR)?;
        Some(Self {
            client: client.parse().ok()?,
            secret: Some(secret)
                .filter(|secret| !secret.is_empty())
                .map(Secret::new)?,
        })
    }
}

/// The token as handed out; it holds the secret.
impl fmt::Display for RegistrationAccessToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}{TOKEN_SEPARATOR}{}",
            self.client,
            self.secret.expose()
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: &str = "s3cr3t";

    #[test]
    fn tokens_parse_back_from_their_text() {
        let token = RegistrationAccessToken {
            client: ClientId::generate(),
            secret: Secret::new(SECRET),
        };
        assert_eq!(
            RegistrationAccessToken::parse(&token.to_string()),
            Some(token)
        );
        assert_eq!(RegistrationAccessToken::parse(SECRET), None);
    }
}
