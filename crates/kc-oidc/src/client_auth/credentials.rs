use kc_crypto::{UnverifiedJws, from_base64};
use kc_model::{ClientIdentifier, Secret};
use percent_encoding::percent_decode_str;
use serde::Deserialize;

use crate::error::{OAuthError, OAuthResult, Reason};
use crate::params::Params;
use crate::vocabulary::{JWT_BEARER_ASSERTION, form_encoding, param, scheme, separator};

/// How a client identified itself on a request.
#[derive(Debug, Clone)]
pub enum ClientCredentials {
    /// Only `client_id`: a public client.
    Identifier(ClientIdentifier),
    /// `client_secret_basic` or `client_secret_post`.
    Secret {
        client_id: ClientIdentifier,
        secret: Secret,
    },
    /// `private_key_jwt` (RFC 7523).
    Assertion {
        client_id: ClientIdentifier,
        assertion: String,
    },
}

impl ClientCredentials {
    /// Credentials from the `Authorization` header and the parameters; using more than one
    /// method is an error.
    pub fn extract(authorization: Option<&str>, params: &Params) -> OAuthResult<Self> {
        let basic = authorization.map(basic_credentials).transpose()?;
        let posted_secret = params.get(param::CLIENT_SECRET);
        let assertion = params.get(param::CLIENT_ASSERTION);
        let methods = [
            basic.is_some(),
            posted_secret.is_some(),
            assertion.is_some(),
        ]
        .into_iter()
        .filter(|used| *used)
        .count();
        if methods > 1 {
            return Err(Reason::MultipleClientAuthentications.into());
        }
        let param_client_id = params.get(param::CLIENT_ID).map(identifier).transpose()?;
        match (basic, posted_secret, assertion) {
            (Some((client_id, secret)), _, _) => {
                if param_client_id.is_some_and(|id| id != client_id) {
                    return Err(Reason::ClientIdMismatch.into());
                }
                Ok(Self::Secret { client_id, secret })
            }
            (None, Some(secret), _) => Ok(Self::Secret {
                client_id: param_client_id.ok_or(Reason::MissingParameter(param::CLIENT_ID))?,
                secret: Secret::new(secret),
            }),
            (None, None, Some(assertion)) => {
                if params.get(param::CLIENT_ASSERTION_TYPE) != Some(JWT_BEARER_ASSERTION) {
                    return Err(Reason::UnsupportedAssertionType.into());
                }
                let subject = assertion_subject(assertion)?;
                if param_client_id.as_ref().is_some_and(|id| *id != subject) {
                    return Err(Reason::ClientIdMismatch.into());
                }
                Ok(Self::Assertion {
                    client_id: subject,
                    assertion: assertion.to_owned(),
                })
            }
            (None, None, None) => param_client_id
                .map(Self::Identifier)
                .ok_or_else(|| Reason::ClientAuthenticationRequired.into()),
        }
    }

    pub fn client_id(&self) -> &ClientIdentifier {
        match self {
            Self::Identifier(client_id)
            | Self::Secret { client_id, .. }
            | Self::Assertion { client_id, .. } => client_id,
        }
    }
}

fn identifier(raw: &str) -> OAuthResult<ClientIdentifier> {
    ClientIdentifier::parse(raw).map_err(|_| Reason::UnknownClient.into())
}

/// RFC 6749 section 2.3.1: both parts are form-urlencoded before base64.
fn basic_credentials(header: &str) -> OAuthResult<(ClientIdentifier, Secret)> {
    let malformed = || OAuthError::from(Reason::MalformedBasicCredentials);
    let (_, encoded) = header
        .split_once(separator::SCHEME)
        .filter(|(name, _)| name.eq_ignore_ascii_case(scheme::BASIC))
        .ok_or(Reason::UnsupportedAuthorizationScheme)?;
    let decoded = from_base64(encoded.trim()).map_err(|_| malformed())?;
    let decoded = String::from_utf8(decoded).map_err(|_| malformed())?;
    let (id, secret) = decoded
        .split_once(separator::BASIC_CREDENTIALS)
        .ok_or_else(malformed)?;
    let form_decode = |part: &str| {
        percent_decode_str(&part.replace(form_encoding::ENCODED_SPACE, form_encoding::SPACE))
            .decode_utf8()
            .map(std::borrow::Cow::into_owned)
            .map_err(|_| malformed())
    };
    Ok((
        identifier(&form_decode(id)?)?,
        Secret::new(form_decode(secret)?),
    ))
}

/// The client an assertion claims to come from, before it is verified.
fn assertion_subject(assertion: &str) -> OAuthResult<ClientIdentifier> {
    #[derive(Deserialize)]
    struct Subject {
        sub: String,
    }
    let malformed = || OAuthError::from(Reason::MalformedAssertion);
    let jws = UnverifiedJws::parse(assertion).map_err(|_| malformed())?;
    let subject: Subject =
        serde_json::from_slice(jws.untrusted_payload()).map_err(|_| malformed())?;
    identifier(&subject.sub)
}

#[cfg(test)]
mod tests {
    use kc_crypto::base64url;

    use super::*;

    fn params(raw: &[(&str, &str)]) -> Params {
        Params::parse(
            raw.iter()
                .map(|(name, value)| ((*name).to_owned(), (*value).to_owned())),
        )
        .unwrap()
    }

    fn basic(credentials: &str) -> String {
        format!(
            "{}{}{}",
            scheme::BASIC,
            separator::SCHEME,
            data_encoding::BASE64.encode(credentials.as_bytes())
        )
    }

    #[test]
    fn basic_credentials_are_form_decoded() {
        let credentials =
            ClientCredentials::extract(Some(&basic("my%2Dapp:s%3Acret+x")), &Params::default())
                .unwrap();
        let ClientCredentials::Secret { client_id, secret } = credentials else {
            panic!("secret expected")
        };
        assert_eq!(client_id, "my-app");
        assert_eq!(secret.expose(), "s:cret x");
    }

    #[test]
    fn one_method_at_a_time() {
        let both = ClientCredentials::extract(
            Some(&basic("app:secret")),
            &params(&[(param::CLIENT_SECRET, "secret")]),
        );
        assert!(both.is_err());
        let mismatch = ClientCredentials::extract(
            Some(&basic("app:secret")),
            &params(&[(param::CLIENT_ID, "other")]),
        );
        assert!(mismatch.is_err());
    }

    #[test]
    fn posted_secret_and_public_clients() {
        let posted = ClientCredentials::extract(
            None,
            &params(&[(param::CLIENT_ID, "app"), (param::CLIENT_SECRET, "s")]),
        )
        .unwrap();
        assert!(matches!(posted, ClientCredentials::Secret { .. }));
        let public =
            ClientCredentials::extract(None, &params(&[(param::CLIENT_ID, "spa")])).unwrap();
        assert!(matches!(public, ClientCredentials::Identifier(_)));
        assert!(ClientCredentials::extract(None, &Params::default()).is_err());
    }

    #[test]
    fn assertions_name_their_client() {
        let header = base64url(br#"{"alg":"RS256"}"#);
        let payload = base64url(br#"{"iss":"app","sub":"app"}"#);
        let assertion = format!("{header}.{payload}.c2ln");
        let credentials = ClientCredentials::extract(
            None,
            &params(&[
                (param::CLIENT_ASSERTION, &assertion),
                (param::CLIENT_ASSERTION_TYPE, JWT_BEARER_ASSERTION),
            ]),
        )
        .unwrap();
        assert_eq!(credentials.client_id(), &"app");
        let wrong_type = ClientCredentials::extract(
            None,
            &params(&[
                (param::CLIENT_ASSERTION, &assertion),
                (param::CLIENT_ASSERTION_TYPE, "x"),
            ]),
        );
        assert!(wrong_type.is_err());
    }
}
