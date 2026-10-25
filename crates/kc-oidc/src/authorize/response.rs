use kc_model::{AuthorizationRequest, ResponseMode};
use url::Url;
use url::form_urlencoded::Serializer;

use crate::error::OAuthError;
use crate::vocabulary::param;

/// Where and how a client receives the authorization response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResponseTarget {
    pub redirect_uri: Url,
    pub mode: ResponseMode,
    pub state: Option<String>,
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
    pub fn of(request: &AuthorizationRequest) -> Self {
        Self {
            redirect_uri: request.redirect_uri.clone(),
            mode: request.response_mode,
            state: request.state.clone(),
        }
    }

    /// The code for the client, with the issuer (RFC 9207).
    pub fn success(&self, issuer: &str, code: &str) -> AuthorizationResponse {
        self.success_with(issuer, code, Vec::new())
    }

    /// The code with `extra` response parameters, e.g. how an application-initiated action
    /// ended.
    pub fn success_with(
        &self,
        issuer: &str,
        code: &str,
        extra: Vec<(&str, String)>,
    ) -> AuthorizationResponse {
        self.respond(
            issuer,
            [(param::CODE, code.to_owned())].into_iter().chain(extra),
        )
    }

    pub fn error(&self, issuer: &str, error: &OAuthError) -> AuthorizationResponse {
        self.respond(
            issuer,
            [
                (param::ERROR, error.kind().code().to_owned()),
                (param::ERROR_DESCRIPTION, error.description()),
            ]
            .into_iter(),
        )
    }

    fn respond<'a>(
        &self,
        issuer: &str,
        fields: impl Iterator<Item = (&'a str, String)>,
    ) -> AuthorizationResponse {
        let fields: Vec<(String, String)> = fields
            .map(|(name, value)| (name.to_owned(), value))
            .chain(
                self.state
                    .iter()
                    .map(|state| (param::STATE.to_owned(), state.clone())),
            )
            .chain([(param::ISSUER.to_owned(), issuer.to_owned())])
            .collect();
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
    use super::*;
    use crate::error::Reason;

    const ISSUER: &str = "https://idp.example/realms/main";

    fn target(mode: ResponseMode) -> ResponseTarget {
        ResponseTarget {
            redirect_uri: Url::parse("https://app.example/cb?tenant=a").unwrap(),
            mode,
            state: Some("s 1".to_owned()),
        }
    }

    #[test]
    fn query_responses_keep_the_registered_query() {
        let AuthorizationResponse::Redirect(url) = target(ResponseMode::Query).success(ISSUER, "c")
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
        let AuthorizationResponse::Redirect(url) =
            target(ResponseMode::Fragment).error(ISSUER, &Reason::LoginRequired.into())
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
        let response = target(ResponseMode::FormPost).success(ISSUER, "c");
        let AuthorizationResponse::FormPost { action, fields } = response else {
            panic!("form post expected")
        };
        assert_eq!(action.as_str(), "https://app.example/cb?tenant=a");
        assert_eq!(fields[0], (param::CODE.to_owned(), "c".to_owned()));
        assert_eq!(fields.len(), 3);
    }
}
