use crate::vocabulary::status;

/// The status of a response (SAML Core 3.2.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Status {
    Success,
    /// The request failed: `code` says on whose side, `detail` why, `message` to a person.
    Failure {
        code: StatusCode,
        detail: Option<StatusDetail>,
        message: Option<String>,
    },
}

/// Top-level codes of failed requests.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StatusCode {
    /// The provider's request was at fault.
    Requester,
    /// The realm could not answer it.
    Responder,
    VersionMismatch,
}

/// Second-level codes: why a request failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StatusDetail {
    AuthnFailed,
    InvalidNameIdPolicy,
    NoAuthnContext,
    /// A passive request would have needed the user.
    NoPassive,
    RequestDenied,
    RequestUnsupported,
    UnsupportedBinding,
}

impl Status {
    pub(crate) const fn uri(&self) -> &'static str {
        match self {
            Self::Success => status::SUCCESS,
            Self::Failure { code, .. } => code.uri(),
        }
    }
}

impl StatusCode {
    pub const fn uri(self) -> &'static str {
        match self {
            Self::Requester => status::REQUESTER,
            Self::Responder => status::RESPONDER,
            Self::VersionMismatch => status::VERSION_MISMATCH,
        }
    }
}

impl StatusDetail {
    pub const fn uri(self) -> &'static str {
        match self {
            Self::AuthnFailed => status::AUTHN_FAILED,
            Self::InvalidNameIdPolicy => status::INVALID_NAME_ID_POLICY,
            Self::NoAuthnContext => status::NO_AUTHN_CONTEXT,
            Self::NoPassive => status::NO_PASSIVE,
            Self::RequestDenied => status::REQUEST_DENIED,
            Self::RequestUnsupported => status::REQUEST_UNSUPPORTED,
            Self::UnsupportedBinding => status::UNSUPPORTED_BINDING,
        }
    }
}
