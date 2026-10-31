use chrono::TimeDelta;
use kc_crypto::{JwsHeader, sign};
use kc_model::vocabulary::claim;
use kc_model::{OidcRequest, Realm, ResponseMode, ResponseSigning, SaturatingTime};
use serde_json::{Map, Value};
use url::Url;
use url::form_urlencoded::Serializer;

use crate::error::{OAuthError, OAuthResult, Reason};
use crate::issue::Issuer;
use crate::vocabulary::param;

/// Where and how a client receives the authorization response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResponseTarget {
    pub redirect_uri: Url,
    pub mode: ResponseMode,
    pub state: Option<String>,
    /// Set when the response parameters come as a signed JWT (JARM).
    pub jwt: Option<ResponseSigning>,
}

/// Who answers authorization requests: the issuer, signing JWT-secured responses with the
/// realm's keys.
#[derive(Debug, Clone, Copy)]
pub struct Responder<'a> {
    pub issuer: Issuer<'a>,
    pub realm: &'a Realm,
}

/// An authorization response, ready to send to the browser.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthorizationResponse {
    Redirect(Url),
    /// A page that posts `fields` to `action` (Form Post Response Mode).
    FormPost {
        action: Url,
        fields: Vec<(String, String)>,
    },
}

impl ResponseTarget {
    pub fn of(request: &OidcRequest) -> Self {
        Self {
            redirect_uri: request.redirect_uri.clone(),
            mode: request.response_mode,
            state: request.state.clone(),
            jwt: request.response_jwt.clone(),
        }
    }

    /// The code for the client, with the issuer (RFC 9207).
    pub fn success(
        &self,
        responder: &Responder<'_>,
        code: &str,
    ) -> OAuthResult<AuthorizationResponse> {
        self.success_with(responder, code, Vec::new())
    }

    /// The code with `extra` response parameters, e.g. how an application-initiated action
    /// ended.
    pub fn success_with(
        &self,
        responder: &Responder<'_>,
        code: &str,
        extra: Vec<(&str, String)>,
    ) -> OAuthResult<AuthorizationResponse> {
        self.respond(
            responder,
            [(param::CODE, code.to_owned())].into_iter().chain(extra),
        )
    }

    pub fn error(
        &self,
        responder: &Responder<'_>,
        error: &OAuthError,
    ) -> OAuthResult<AuthorizationResponse> {
        self.respond(
            responder,
            [
                (param::ERROR, error.kind().code().to_owned()),
                (param::ERROR_DESCRIPTION, error.description()),
            ]
            .into_iter(),
        )
    }

    /// `fields` with the state and the issuer, as they are or as one signed `response`.
    fn respond<'a>(
        &self,
        responder: &Responder<'_>,
        fields: impl Iterator<Item = (&'a str, String)>,
    ) -> OAuthResult<AuthorizationResponse> {
        let fields: Vec<(String, String)> = fields
            .map(|(name, value)| (name.to_owned(), value))
            .chain(
                self.state
                    .iter()
                    .map(|state| (param::STATE.to_owned(), state.clone())),
            )
            .chain([(param::ISSUER.to_owned(), responder.issuer.url.to_owned())])
            .collect();
        let fields = match &self.jwt {
            None => fields,
            Some(signing) => vec![(
                param::RESPONSE.to_owned(),
                secured(responder, signing, fields)?,
            )],
        };
        Ok(self.delivered(fields))
    }

    fn delivered(&self, fields: Vec<(String, String)>) -> AuthorizationResponse {
        match self.mode {
            ResponseMode::Query => {
                let query = self
                    .redirect_uri
                    .query_pairs()
                    .chain(
                        fields
                            .iter()
                            .map(|(name, value)| (name.into(), value.into())),
                    )
                    .fold(
                        Serializer::new(String::new()),
                        |serializer, (name, value)| appended(serializer, &name, &value),
                    )
                    .finish();
                AuthorizationResponse::Redirect(with_query(self.redirect_uri.clone(), &query))
            }
            ResponseMode::Fragment => {
                let fragment = fields
                    .iter()
                    .fold(
                        Serializer::new(String::new()),
                        |serializer, (name, value)| appended(serializer, name, value),
                    )
                    .finish();
                AuthorizationResponse::Redirect(with_fragment(self.redirect_uri.clone(), &fragment))
            }
            ResponseMode::FormPost => AuthorizationResponse::FormPost {
                action: self.redirect_uri.clone(),
                fields,
            },
        }
    }
}

/// The response parameters `fields` as a JWT for the client, valid as long as an authorization
/// code (JARM section 2.1).
fn secured(
    responder: &Responder<'_>,
    signing: &ResponseSigning,
    fields: Vec<(String, String)>,
) -> OAuthResult<String> {
    let tokens = &responder.realm.tokens;
    let algorithm = signing.algorithm.unwrap_or(tokens.signature_algorithm);
    let key = responder
        .issuer
        .keys
        .signer(algorithm.into())
        .ok_or(Reason::NoSigningKey)?;
    let lifespan = TimeDelta::from_std(tokens.authorization_code_lifespan)
        .map_err(|_| OAuthError::from(Reason::Internal))?;
    let claims: Map<String, Value> = fields
        .into_iter()
        .map(|(name, value)| (name, Value::String(value)))
        .chain([
            (
                claim::AUDIENCE.to_owned(),
                Value::String(signing.audience.to_string()),
            ),
            (
                claim::EXPIRES_AT.to_owned(),
                Value::from(responder.issuer.now.saturating_add(lifespan).timestamp()),
            ),
        ])
        .collect();
    let payload = serde_json::to_vec(&Value::Object(claims)).map_err(|_| Reason::Internal)?;
    sign(&JwsHeader::for_key(key), &payload, key).map_err(|_| Reason::Internal.into())
}

fn appended(
    mut serializer: Serializer<'static, String>,
    name: &str,
    value: &str,
) -> Serializer<'static, String> {
    serializer.append_pair(name, value);
    serializer
}

fn with_query(mut url: Url, query: &str) -> Url {
    url.set_query(Some(query));
    url
}

fn with_fragment(mut url: Url, fragment: &str) -> Url {
    url.set_fragment(Some(fragment));
    url
}

#[cfg(test)]
mod tests {
    use chrono::Utc;
    use kc_crypto::{KeyRing, UnverifiedJws, generate_key};
    use kc_model::{KeyAlgorithm, RealmId, RealmKeyId, TenantContext, TenantId};

    use super::*;
    use crate::error::Reason;

    const ISSUER: &str = "https://idp.example/realms/main";
    const CLIENT: &str = "app";

    fn realm() -> Realm {
        Realm::new(
            RealmId::generate(),
            TenantContext::new(TenantId::generate()),
            "main".parse().unwrap(),
        )
    }

    fn keys(realm: &Realm) -> KeyRing {
        let key = generate_key(
            RealmKeyId::generate(),
            realm.context(),
            KeyAlgorithm::Rs256,
            Utc::now(),
        )
        .unwrap();
        KeyRing::load(&[key]).unwrap()
    }

    fn responder<'a>(realm: &'a Realm, keys: &'a KeyRing) -> Responder<'a> {
        Responder {
            issuer: Issuer {
                url: ISSUER,
                keys,
                now: Utc::now(),
            },
            realm,
        }
    }

    fn target(mode: ResponseMode) -> ResponseTarget {
        ResponseTarget {
            redirect_uri: Url::parse("https://app.example/cb?tenant=a").unwrap(),
            mode,
            state: Some("s 1".to_owned()),
            jwt: None,
        }
    }

    #[test]
    fn query_responses_keep_the_registered_query() {
        let realm = realm();
        let keys = keys(&realm);
        let Ok(AuthorizationResponse::Redirect(url)) =
            target(ResponseMode::Query).success(&responder(&realm, &keys), "c")
        else {
            panic!("redirect expected")
        };
        assert_eq!(
            url.as_str(),
            "https://app.example/cb?tenant=a&code=c&state=s+1&iss=https%3A%2F%2Fidp.example%2Frealms%2Fmain"
        );
    }

    #[test]
    fn errors_go_to_the_fragment_when_asked() {
        let realm = realm();
        let keys = keys(&realm);
        let Ok(AuthorizationResponse::Redirect(url)) = target(ResponseMode::Fragment)
            .error(&responder(&realm, &keys), &Reason::LoginRequired.into())
        else {
            panic!("redirect expected")
        };
        assert_eq!(url.query(), Some("tenant=a"));
        assert!(
            url.fragment()
                .unwrap()
                .starts_with("error=login_required&error_description=")
        );
    }

    #[test]
    fn form_post_carries_the_fields() {
        let realm = realm();
        let keys = keys(&realm);
        let response = target(ResponseMode::FormPost).success(&responder(&realm, &keys), "c");
        let Ok(AuthorizationResponse::FormPost { action, fields }) = response else {
            panic!("form post expected")
        };
        assert_eq!(action.as_str(), "https://app.example/cb?tenant=a");
        assert_eq!(fields[0], (param::CODE.to_owned(), "c".to_owned()));
        assert_eq!(fields.len(), 3);
    }

    #[test]
    fn jwt_responses_sign_the_fields_for_the_client() {
        let realm = realm();
        let keys = keys(&realm);
        let target = ResponseTarget {
            jwt: Some(ResponseSigning {
                audience: CLIENT.parse().unwrap(),
                algorithm: None,
            }),
            ..target(ResponseMode::FormPost)
        };
        let Ok(AuthorizationResponse::FormPost { fields, .. }) =
            target.success(&responder(&realm, &keys), "c")
        else {
            panic!("form post expected")
        };
        let [(name, response)] = fields.as_slice() else {
            panic!("one field expected")
        };
        assert_eq!(name, param::RESPONSE);
        let jws = UnverifiedJws::parse(response).unwrap();
        let signer = keys.verifier(jws.header().kid.as_deref().unwrap()).unwrap();
        let claims: Value = serde_json::from_slice(&jws.verify(signer).unwrap()).unwrap();
        assert_eq!(claims[param::CODE], "c");
        assert_eq!(claims[param::STATE], "s 1");
        assert_eq!(claims[claim::ISSUER], ISSUER);
        assert_eq!(claims[claim::AUDIENCE], CLIENT);
        assert!(claims[claim::EXPIRES_AT].is_i64());

        let unsigned = ResponseTarget {
            jwt: Some(ResponseSigning {
                audience: CLIENT.parse().unwrap(),
                algorithm: Some(kc_model::realm::SignatureAlgorithm::Es256),
            }),
            ..target
        };
        assert_eq!(
            unsigned
                .success(&responder(&realm, &keys), "c")
                .unwrap_err()
                .reason(),
            &Reason::NoSigningKey
        );
    }
}
