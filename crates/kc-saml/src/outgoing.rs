use kc_crypto::{SigningKey, base64};
use kc_model::SamlBinding;
use kc_xmlsec::{Element, SignatureMethod, serialize, sign_enveloped};
use miniz_oxide::deflate::compress_to_vec;
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use url::Url;

use crate::binding::MessageKind;
use crate::error::{SamlError, SamlResult};
use crate::response::ISSUER_FIRST;
use crate::vocabulary::{parameter, query};

/// The compression level of HTTP-Redirect messages, miniz's default.
const DEFLATE_LEVEL: u8 = 6;

/// A message on its way to a provider through the browser.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outgoing {
    /// A form the browser posts to `action` (SAML Bindings 3.5.4).
    Post {
        action: Url,
        fields: Vec<(&'static str, String)>,
    },
    /// A redirect of the browser (SAML Bindings 3.4.4).
    Redirect { location: Url },
}

/// `message` with `relay_state` to `destination` by `binding`, signed by `signer` when given:
/// enveloped over HTTP-POST, in the query over HTTP-Redirect.
pub(crate) fn send(
    message: Element,
    kind: MessageKind,
    destination: &Url,
    binding: SamlBinding,
    relay_state: Option<&str>,
    signer: Option<&SigningKey>,
) -> SamlResult<Outgoing> {
    match binding {
        SamlBinding::HttpPost => {
            let enveloped = match signer {
                Some(key) => sign_enveloped(&message, key, key.certificate(), ISSUER_FIRST)
                    .map_err(|err| SamlError::internal(err.to_string()))?,
                None => message,
            };
            Ok(Outgoing::Post {
                action: destination.clone(),
                fields: [(kind.parameter(), base64(serialize(&enveloped).as_bytes()))]
                    .into_iter()
                    .chain(
                        relay_state
                            .map(|relay_state| (parameter::RELAY_STATE, relay_state.to_owned())),
                    )
                    .collect(),
            })
        }
        SamlBinding::HttpRedirect => {
            let deflated = compress_to_vec(serialize(&message).as_bytes(), DEFLATE_LEVEL);
            let unsigned: Vec<(&str, String)> = [(kind.parameter(), base64(&deflated))]
                .into_iter()
                .chain(
                    relay_state.map(|relay_state| (parameter::RELAY_STATE, relay_state.to_owned())),
                )
                .collect();
            let parameters = match signer {
                Some(key) => {
                    let method = SignatureMethod::of_key(key.algorithm())
                        .ok_or_else(|| SamlError::unsupported("signing with a symmetric key"))?;
                    let covered = [
                        unsigned,
                        vec![(parameter::SIG_ALG, method.uri().to_owned())],
                    ]
                    .concat();
                    let signature = key
                        .sign(encoded(&covered).as_bytes())
                        .map_err(|err| SamlError::internal(err.to_string()))?;
                    [covered, vec![(parameter::SIGNATURE, base64(&signature))]].concat()
                }
                None => unsigned,
            };
            let query = [destination.query(), Some(encoded(&parameters).as_str())]
                .into_iter()
                .flatten()
                .filter(|part| !part.is_empty())
                .collect::<Vec<_>>()
                .join(query::PAIRS);
            let mut location = destination.clone();
            location.set_query(Some(&query));
            Ok(Outgoing::Redirect { location })
        }
    }
}

/// `parameters` as a query string, each value percent-encoded.
fn encoded(parameters: &[(&str, String)]) -> String {
    parameters
        .iter()
        .map(|(name, value)| {
            [
                *name,
                query::NAME_VALUE,
                &utf8_percent_encode(value, NON_ALPHANUMERIC).to_string(),
            ]
            .concat()
        })
        .collect::<Vec<_>>()
        .join(query::PAIRS)
}
