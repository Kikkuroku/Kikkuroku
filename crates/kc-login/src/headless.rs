use kc_authn::vocabulary::field;
use kc_authn::{ConsentLasting, CredentialChoice, CurrentPassword, Message, Page};
use kc_model::{AuthenticationSessionId, CredentialId, FlowStepId, Secret};
use kc_oidc::authorize::AuthorizationResponse;
use kc_oidc::vocabulary::param;
use serde::Serialize;

use crate::service::{Login, Outcome};

mod profile;

pub use self::profile::{ProfileAttribute, ProfileError};
use crate::vocabulary::consent;

/// A headless login's state after a request, as the JSON API returns it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum HeadlessStep {
    /// Answer `challenge` with its fields to continue `session`.
    Challenge {
        session: AuthenticationSessionId,
        /// Which challenge of the login this is; sent back with the answer.
        step: String,
        /// Proves that the answer is to this challenge; sent back with the answer.
        step_token: String,
        challenge: Challenge,
        /// Key of a message about the previous answer.
        message: Option<&'static str>,
    },
    /// Exchange `code` at the token endpoint with the PKCE verifier.
    Authorized { code: String, state: Option<String> },
    /// The login cannot go on.
    Failed { error: String },
}

/// What the user has to provide next; `fields` names the form fields to send.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Challenge {
    Credentials {
        username: Option<String>,
        fields: Vec<&'static str>,
    },
    Username {
        username: Option<String>,
        fields: Vec<&'static str>,
    },
    Password {
        username: String,
        fields: Vec<&'static str>,
    },
    /// `credentials` lists the user's OTP credentials when they have several; the code is
    /// checked against the one `selected_credential` names, else the first.
    Otp {
        #[serde(skip_serializing_if = "Vec::is_empty")]
        credentials: Vec<OtpCredential>,
        fields: Vec<&'static str>,
    },
    UpdatePassword {
        fields: Vec<&'static str>,
    },
    ConfigureTotp {
        secret: String,
        provisioning_uri: String,
        fields: Vec<&'static str>,
    },
    /// `lasting` is `session`, or `until_revoked` for offline access.
    Consent {
        client: String,
        scopes: Vec<String>,
        resources: Vec<String>,
        lasting: &'static str,
        fields: Vec<&'static str>,
    },
    Terms {
        fields: Vec<&'static str>,
    },
    /// The user's profile misses what the realm's user profile asks for: send every attribute
    /// by its `name`.
    UpdateProfile {
        attributes: Vec<ProfileAttribute>,
        #[serde(skip_serializing_if = "Vec::is_empty")]
        errors: Vec<ProfileError>,
    },
    /// Choose one of `options`, another way to authenticate, by its `step`.
    SelectAuthenticator {
        options: Vec<AuthenticatorOption>,
        fields: Vec<&'static str>,
    },
    /// The step needs a browser (e.g. registration or a link sent by e-mail).
    BrowserRequired,
}

/// A way to authenticate a headless client may choose; `label` is a message key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AuthenticatorOption {
    pub step: FlowStepId,
    pub label: &'static str,
}

/// An OTP credential of the user a headless client may choose.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OtpCredential {
    pub id: CredentialId,
    pub label: Option<String>,
}

/// Error keys of headless failures that are not flow messages.
mod error {
    pub(super) const BROWSER_REQUIRED: &str = "browser_required";
    pub(super) const MISSING_CODE: &str = "missing_code";
}

impl HeadlessStep {
    pub fn of(login: &Login) -> Self {
        match &login.outcome {
            Outcome::Page {
                page,
                session,
                step,
                token,
                ..
            } => {
                let (challenge, message) = challenge(page);
                Self::Challenge {
                    session: *session,
                    step: step.to_string(),
                    step_token: token.as_str().to_owned(),
                    challenge,
                    message: message.map(Message::key),
                }
            }
            Outcome::Respond(response) => authorized(response),
            Outcome::Error(message) => Self::Failed {
                error: message.key().to_owned(),
            },
            Outcome::Failed(failure) => Self::Failed {
                error: failure.message_key().to_owned(),
            },
            _ => Self::Failed {
                error: error::BROWSER_REQUIRED.to_owned(),
            },
        }
    }
}

fn authorized(response: &AuthorizationResponse) -> HeadlessStep {
    let fields: Vec<(String, String)> = match response {
        AuthorizationResponse::Redirect(url) => url
            .query_pairs()
            .chain(
                url.fragment()
                    .map(|fragment| url::form_urlencoded::parse(fragment.as_bytes()))
                    .into_iter()
                    .flatten(),
            )
            .map(|(name, value)| (name.into_owned(), value.into_owned()))
            .collect(),
        AuthorizationResponse::FormPost { fields, .. } => fields.clone(),
    };
    let value = |name: &str| {
        fields
            .iter()
            .find(|(field, _)| field == name)
            .map(|(_, value)| value.clone())
    };
    match (value(param::CODE), value(param::ERROR)) {
        (Some(code), _) => HeadlessStep::Authorized {
            code,
            state: value(param::STATE),
        },
        (None, Some(error)) => HeadlessStep::Failed { error },
        (None, None) => HeadlessStep::Failed {
            error: error::MISSING_CODE.to_owned(),
        },
    }
}

fn challenge(page: &Page) -> (Challenge, Option<Message>) {
    match page {
        Page::Login {
            username, message, ..
        } => (
            Challenge::Credentials {
                username: username.clone(),
                fields: vec![field::USERNAME, field::PASSWORD],
            },
            *message,
        ),
        Page::Username {
            username, message, ..
        } => (
            Challenge::Username {
                username: username.clone(),
                fields: vec![field::USERNAME],
            },
            *message,
        ),
        Page::Password { username, message } => (
            Challenge::Password {
                username: username.clone(),
                fields: vec![field::USERNAME, field::PASSWORD],
            },
            *message,
        ),
        Page::SelectAuthenticator { options } => (
            Challenge::SelectAuthenticator {
                options: options
                    .iter()
                    .map(|option| AuthenticatorOption {
                        step: option.step,
                        label: option.label,
                    })
                    .collect(),
                fields: vec![field::AUTHENTICATOR],
            },
            None,
        ),
        Page::Otp {
            credentials,
            message,
            ..
        } => (otp(credentials), *message),
        Page::UpdatePassword {
            current, message, ..
        } => (
            Challenge::UpdatePassword {
                fields: (*current == CurrentPassword::Asked)
                    .then_some(field::PASSWORD)
                    .into_iter()
                    .chain([
                        field::PASSWORD_NEW,
                        field::PASSWORD_CONFIRM,
                        field::LOGOUT_SESSIONS,
                    ])
                    .collect(),
            },
            *message,
        ),
        Page::ConfigureTotp {
            secret,
            provisioning_uri,
            message,
        } => (configure_totp(secret, provisioning_uri), *message),
        Page::Consent {
            client,
            scopes,
            resources,
            lasting,
            message,
        } => (
            Challenge::Consent {
                client: client.clone(),
                scopes: scopes.clone(),
                resources: resources.clone(),
                lasting: match lasting {
                    ConsentLasting::Session => consent::SESSION,
                    ConsentLasting::UntilRevoked => consent::UNTIL_REVOKED,
                },
                fields: vec![field::CONSENT],
            },
            *message,
        ),
        Page::Terms => (
            Challenge::Terms {
                fields: vec![field::TERMS],
            },
            None,
        ),
        Page::UpdateProfile { attributes, errors } => {
            (profile::challenge(attributes, errors), None)
        }
        _ => (Challenge::BrowserRequired, None),
    }
}

/// A new TOTP credential to set up from `secret`, which `provisioning_uri` also carries.
fn configure_totp(secret: &Secret, provisioning_uri: &str) -> Challenge {
    Challenge::ConfigureTotp {
        secret: secret.expose().to_owned(),
        provisioning_uri: provisioning_uri.to_owned(),
        fields: vec![field::OTP, field::LOGOUT_SESSIONS],
    }
}

/// A one-time code; with several OTP credentials, which one it is from.
fn otp(credentials: &[CredentialChoice]) -> Challenge {
    Challenge::Otp {
        credentials: credentials
            .iter()
            .map(|choice| OtpCredential {
                id: choice.id,
                label: choice.label.clone(),
            })
            .collect(),
        fields: if credentials.is_empty() {
            vec![field::OTP]
        } else {
            vec![field::OTP, field::SELECTED_CREDENTIAL]
        },
    }
}
