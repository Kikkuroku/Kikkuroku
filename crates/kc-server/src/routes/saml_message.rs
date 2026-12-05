//! Reading SAML messages off the async workers.

use kc_saml::{Received, SamlResult};
use kc_xmlsec::Limits;

use crate::error::ApiError;

/// A SAML message as its binding carried it, owned so that it is read elsewhere.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Carried {
    /// The raw query string of the HTTP-Redirect binding.
    Redirect(String),
    /// The decoded form fields of the HTTP-POST binding.
    Post(Vec<(String, String)>),
}

impl Carried {
    fn read(&self) -> SamlResult<Received> {
        let limits = Limits::default();
        match self {
            Self::Redirect(query) => Received::from_redirect(query, &limits),
            Self::Post(fields) => Received::from_post(
                fields
                    .iter()
                    .map(|(name, value)| (name.as_str(), value.as_str())),
                &limits,
            ),
        }
    }
}

/// The message `carried` holds, decoded, inflated and parsed on the blocking pool: up to
/// 1 MiB of XML is CPU work that would hold an async worker. A read that panicked or was
/// cancelled is a server error.
pub(crate) async fn received(carried: Carried) -> Result<SamlResult<Received>, ApiError> {
    tokio::task::spawn_blocking(move || carried.read())
        .await
        .map_err(|err| {
            tracing::error!(error = %err, "reading a SAML message failed");
            ApiError::internal()
        })
}

#[cfg(test)]
mod tests {
    use kc_crypto::base64;
    use kc_saml::SamlMessage;
    use kc_saml::vocabulary::parameter;
    use miniz_oxide::deflate::compress_to_vec;

    use super::*;

    const DEFLATE_LEVEL: u8 = 6;
    const REQUEST: &str = "<samlp:LogoutRequest \
        xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" ID=\"_r\" Version=\"2.0\"/>";

    #[tokio::test(flavor = "current_thread")]
    async fn messages_of_both_bindings_are_read_on_the_blocking_pool() {
        let posted = Carried::Post(vec![(
            parameter::SAML_REQUEST.to_owned(),
            base64(REQUEST.as_bytes()),
        )]);
        let deflated = base64(&compress_to_vec(REQUEST.as_bytes(), DEFLATE_LEVEL));
        let query = url::form_urlencoded::Serializer::new(String::new())
            .append_pair(parameter::SAML_REQUEST, &deflated)
            .finish();
        for carried in [posted, Carried::Redirect(query)] {
            let read = received(carried).await.ok().and_then(Result::ok);
            assert_eq!(
                read.and_then(|read| read.message()),
                Some(SamlMessage::LogoutRequest)
            );
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn unreadable_messages_are_refused_not_failures() {
        let carried = Carried::Redirect("SAMLRequest=!".to_owned());
        assert!(matches!(received(carried).await, Ok(Err(_))));
    }
}
