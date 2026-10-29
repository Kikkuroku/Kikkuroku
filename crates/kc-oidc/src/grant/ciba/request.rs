use std::time::Duration;

use kc_model::vocabulary::separator::SPACE_DELIMITED;
use serde::Serialize;

use crate::error::{OAuthResult, Reason};
use crate::params::Params;
use crate::scope::ScopeRequest;
use crate::vocabulary::{ciba, param};

/// A backchannel authentication request (CIBA section 7.1) as the client sent it, checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct BackchannelRequest {
    pub(super) scope: String,
    pub(super) login_hint: String,
    pub(super) binding_message: Option<BindingMessage>,
    pub(super) requested_expiry: Option<Duration>,
    /// Space-delimited, as requested.
    pub(super) acr_values: Option<String>,
}

impl BackchannelRequest {
    /// Refuses user codes, client notification tokens and hints other than `login_hint`; the
    /// scope has to contain `openid`.
    pub(super) fn parse(params: &Params) -> OAuthResult<Self> {
        if params.get(param::USER_CODE).is_some() {
            return Err(Reason::UserCodeUnsupported.into());
        }
        if params.get(param::CLIENT_NOTIFICATION_TOKEN).is_some() {
            return Err(Reason::PingModeUnsupported.into());
        }
        if [param::ID_TOKEN_HINT, param::LOGIN_HINT_TOKEN]
            .into_iter()
            .any(|hint| params.get(hint).is_some())
        {
            return Err(Reason::UnsupportedUserHint.into());
        }
        let login_hint = params.require(param::LOGIN_HINT)?.to_owned();
        let scope = params.require(param::SCOPE)?;
        if !ScopeRequest::parse(Some(scope)).openid() {
            return Err(Reason::BackchannelWithoutOpenId.into());
        }
        Ok(Self {
            scope: scope.to_owned(),
            login_hint,
            binding_message: params
                .get(param::BINDING_MESSAGE)
                .map(BindingMessage::parse)
                .transpose()?,
            requested_expiry: params
                .get(param::REQUESTED_EXPIRY)
                .map(requested_expiry)
                .transpose()?,
            acr_values: params
                .get(param::ACR_VALUES)
                .map(|values| {
                    values
                        .split_ascii_whitespace()
                        .collect::<Vec<_>>()
                        .join(SPACE_DELIMITED)
                })
                .filter(|values| !values.is_empty()),
        })
    }
}

/// A positive number of seconds.
fn requested_expiry(raw: &str) -> OAuthResult<Duration> {
    raw.parse::<u64>()
        .ok()
        .filter(|seconds| *seconds > 0)
        .map(Duration::from_secs)
        .ok_or_else(|| Reason::InvalidRequestedExpiry.into())
}

/// The message shown on both the client's and the user's device (CIBA section 7.1): up to
/// [`ciba::BINDING_MESSAGE_MAX_CHARS`] ASCII letters, digits and
/// [`ciba::BINDING_MESSAGE_SYMBOLS`], not blank.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct BindingMessage(String);

impl BindingMessage {
    pub fn parse(raw: &str) -> OAuthResult<Self> {
        let allowed =
            |c: char| c.is_ascii_alphanumeric() || ciba::BINDING_MESSAGE_SYMBOLS.contains(&c);
        let valid = !raw.trim().is_empty()
            && raw.chars().count() <= ciba::BINDING_MESSAGE_MAX_CHARS
            && raw.chars().all(allowed);
        if valid {
            Ok(Self(raw.to_owned()))
        } else {
            Err(Reason::InvalidBindingMessage.into())
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const USER: &str = "jane";
    const OPENID: &str = "openid";
    const PROFILE: &str = "profile";
    const MESSAGE: &str = "Pay 10 EUR #W4SCT";
    const EXPIRY_SECONDS: u64 = 30;
    const ZERO: &str = "0";
    const PADDED_ACR_VALUES: &str = " gold  silver ";
    const ACR_VALUES: &str = "gold silver";
    const EXTRA_CHARACTER: &str = "x";
    const REFUSED_MESSAGES: [&str; 4] = ["   ", "line\nbreak", "<b>bold</b>", "Zahlung über 10 €"];

    fn params(pairs: &[(&str, &str)]) -> Params {
        Params::parse(
            pairs
                .iter()
                .map(|(name, value)| ((*name).to_owned(), (*value).to_owned())),
        )
        .unwrap()
    }

    fn reason(pairs: &[(&str, &str)]) -> Reason {
        BackchannelRequest::parse(&params(pairs))
            .unwrap_err()
            .reason()
            .clone()
    }

    #[test]
    fn requests_name_the_user_by_login_hint_and_ask_for_openid() {
        let expiry = EXPIRY_SECONDS.to_string();
        let request = BackchannelRequest::parse(&params(&[
            (param::SCOPE, OPENID),
            (param::LOGIN_HINT, USER),
            (param::BINDING_MESSAGE, MESSAGE),
            (param::REQUESTED_EXPIRY, &expiry),
            (param::ACR_VALUES, PADDED_ACR_VALUES),
        ]))
        .unwrap();
        assert_eq!(request.login_hint, USER);
        assert_eq!(
            request.binding_message.as_ref().map(BindingMessage::as_str),
            Some(MESSAGE)
        );
        assert_eq!(
            request.requested_expiry,
            Some(Duration::from_secs(EXPIRY_SECONDS))
        );
        assert_eq!(request.acr_values.as_deref(), Some(ACR_VALUES));

        let hinted = [(param::SCOPE, OPENID), (param::LOGIN_HINT, USER)];
        assert_eq!(
            reason(&[(param::SCOPE, OPENID)]),
            Reason::MissingParameter(param::LOGIN_HINT)
        );
        assert_eq!(
            reason(&[(param::SCOPE, PROFILE), (param::LOGIN_HINT, USER)]),
            Reason::BackchannelWithoutOpenId
        );
        for (extra, refused) in [
            (param::USER_CODE, Reason::UserCodeUnsupported),
            (param::ID_TOKEN_HINT, Reason::UnsupportedUserHint),
            (param::LOGIN_HINT_TOKEN, Reason::UnsupportedUserHint),
            (
                param::CLIENT_NOTIFICATION_TOKEN,
                Reason::PingModeUnsupported,
            ),
            (param::REQUESTED_EXPIRY, Reason::InvalidRequestedExpiry),
        ] {
            assert_eq!(
                reason(&[hinted.as_slice(), &[(extra, ZERO)]].concat()),
                refused
            );
        }
    }

    #[test]
    fn binding_messages_are_short_plain_text() {
        let longest = EXTRA_CHARACTER.repeat(ciba::BINDING_MESSAGE_MAX_CHARS);
        assert!(BindingMessage::parse(MESSAGE).is_ok());
        assert!(BindingMessage::parse(&longest).is_ok());
        let too_long = [longest.as_str(), EXTRA_CHARACTER].concat();
        for refused in REFUSED_MESSAGES.into_iter().chain([too_long.as_str()]) {
            assert_eq!(
                BindingMessage::parse(refused).unwrap_err().reason(),
                &Reason::InvalidBindingMessage,
                "{refused}"
            );
        }
    }
}
