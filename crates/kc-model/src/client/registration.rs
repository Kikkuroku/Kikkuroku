use std::fmt;

use crate::ids::ClientId;
use crate::secret::Secret;

/// Between the client's id and the secret of a registration access token.
const TOKEN_SEPARATOR: char = '.';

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
