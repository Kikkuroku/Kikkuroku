//! Keycloak's attributes of encrypted content: the client's keys and the algorithms of ID
//! tokens, user info and request objects.

use serde_json::Value;

use super::KcClient;
use crate::json::{member, text, with_members};
use crate::vocabulary::{attribute, client};

/// Keycloak's `alg` and `enc` attributes of one kind of encrypted content.
#[derive(Clone, Copy)]
struct Algorithms {
    alg: &'static str,
    enc: &'static str,
}

const ID_TOKEN: Algorithms = Algorithms {
    alg: attribute::ID_TOKEN_ENCRYPTION_ALG,
    enc: attribute::ID_TOKEN_ENCRYPTION_ENC,
};
const USERINFO: Algorithms = Algorithms {
    alg: attribute::USERINFO_ENCRYPTION_ALG,
    enc: attribute::USERINFO_ENCRYPTION_ENC,
};
const REQUEST_OBJECT: Algorithms = Algorithms {
    alg: attribute::REQUEST_OBJECT_ENCRYPTION_ALG,
    enc: attribute::REQUEST_OBJECT_ENCRYPTION_ENC,
};

/// The Keycloak attributes standing for the native encryption settings of `oidc`.
pub(super) fn encryption_attributes(oidc: &Value) -> Vec<(&'static str, Option<String>)> {
    let encryption = member(oidc, client::ENCRYPTION);
    let jwks_uri = text(member(encryption, client::JWKS_URI));
    let jwks = Some(member(encryption, client::JWKS))
        .filter(|jwks| jwks.is_object())
        .map(Value::to_string);
    [
        algorithms(ID_TOKEN, member(encryption, client::ID_TOKEN)),
        algorithms(USERINFO, member(encryption, client::USERINFO)),
        algorithms(
            REQUEST_OBJECT,
            member(member(oidc, client::REQUEST_OBJECTS), client::ENCRYPTION),
        ),
    ]
    .into_iter()
    .flatten()
    .chain([
        (
            attribute::USE_JWKS_URL,
            Some(jwks_uri.is_some().to_string()),
        ),
        (attribute::JWKS_URL, jwks_uri),
        (attribute::USE_JWKS_STRING, Some(jwks.is_some().to_string())),
        (attribute::JWKS_STRING, jwks),
    ])
    .collect()
}

fn algorithms(names: Algorithms, native: &Value) -> [(&'static str, Option<String>); 2] {
    [
        (names.alg, text(member(native, client::KEY_MANAGEMENT))),
        (names.enc, text(member(native, client::CONTENT))),
    ]
}

impl KcClient {
    /// The native encryption settings `current` with what this representation's attributes
    /// say, when they say anything.
    pub(super) fn encryption_onto(&self, current: &Value) -> Option<Value> {
        let (jwks_uri, jwks) = self.keys();
        let updates = [
            (client::JWKS_URI, jwks_uri),
            (client::JWKS, jwks),
            (
                client::ID_TOKEN,
                self.algorithms_onto(ID_TOKEN, member(current, client::ID_TOKEN)),
            ),
            (
                client::USERINFO,
                self.algorithms_onto(USERINFO, member(current, client::USERINFO)),
            ),
        ];
        updates
            .iter()
            .any(|(_, update)| update.is_some())
            .then(|| with_members(current.clone(), updates))
    }

    /// The native encryption of request objects `current` with what this representation's
    /// attributes say, when they say anything.
    pub(super) fn request_object_encryption_onto(&self, current: &Value) -> Option<Value> {
        self.algorithms_onto(REQUEST_OBJECT, current)
    }

    /// `current` with the `alg` and `enc` attributes of `names`: an empty `alg` turns encryption
    /// off, an `enc` alone changes the content encryption of encryption that is on.
    fn algorithms_onto(&self, names: Algorithms, current: &Value) -> Option<Value> {
        let enc = self
            .attribute(names.enc)
            .filter(|enc| !enc.is_empty())
            .map(Value::from);
        match self.attribute(names.alg) {
            Some("") => Some(Value::Null),
            Some(alg) => Some(with_members(
                current.clone(),
                [
                    (client::KEY_MANAGEMENT, Some(Value::from(alg))),
                    (client::CONTENT, enc),
                ],
            )),
            None => enc
                .filter(|_| current.is_object())
                .map(|enc| with_members(current.clone(), [(client::CONTENT, Some(enc))])),
        }
    }

    /// The native `jwksUri` and `jwks` Keycloak's `use.jwks.*` attributes stand for, when they
    /// say anything: a URL in use wins, a switch turned off clears its keys. A JWK Set that is
    /// no JSON goes on as text, for the native API to refuse.
    fn keys(&self) -> (Option<Value>, Option<Value>) {
        let used = |name| self.attribute(name).map(|value| value == attribute::TRUE);
        let given = |name| self.attribute(name).filter(|value| !value.is_empty());
        let url = used(attribute::USE_JWKS_URL).map(|on| {
            given(attribute::JWKS_URL)
                .filter(|_| on)
                .map_or(Value::Null, Value::from)
        });
        let jwks = if url.as_ref().is_some_and(|url| !url.is_null()) {
            Some(Value::Null)
        } else {
            used(attribute::USE_JWKS_STRING).map(|on| {
                given(attribute::JWKS_STRING)
                    .filter(|_| on)
                    .map_or(Value::Null, |jwks| {
                        serde_json::from_str(jwks).unwrap_or_else(|_| Value::from(jwks))
                    })
            })
        };
        (url, jwks)
    }
}
