mod reason;

use std::error::Error;
use std::fmt;

use kc_crypto::CryptoError;
use kc_storage::StorageError;

use crate::claims::MapperError;

pub use self::reason::Reason;

/// An OAuth error response (RFC 6749 section 5.2 and its extensions).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OAuthError {
    reason: Reason,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum OAuthErrorKind {
    InvalidRequest,
    InvalidClient,
    InvalidGrant,
    UnauthorizedClient,
    UnsupportedGrantType,
    UnsupportedResponseType,
    InvalidScope,
    AccessDenied,
    LoginRequired,
    InteractionRequired,
    ConsentRequired,
    UnmetAuthenticationRequirements,
    RequestNotSupported,
    RequestUriNotSupported,
    InvalidRequestUri,
    /// The requested audience or resource is unknown, malformed or not allowed (RFC 8693
    /// section 2.2.2, RFC 8707 section 2).
    InvalidTarget,
    /// The user has not decided yet (RFC 8628 section 3.5, CIBA section 11).
    AuthorizationPending,
    /// The client polls faster than the interval allows (RFC 8628 section 3.5, CIBA section 11).
    SlowDown,
    ExpiredToken,
    /// The bearer token is invalid (RFC 6750).
    InvalidToken,
    /// The bearer token lacks a required scope (RFC 6750).
    InsufficientScope,
    ServerError,
    TemporarilyUnavailable,
    /// The value of a registration request's metadata is refused (RFC 7591 section 3.2.2).
    InvalidClientMetadata,
    /// A registration request's redirect URIs are refused (RFC 7591 section 3.2.2).
    InvalidRedirectUri,
    /// The DPoP proof is invalid, or a required one is missing (RFC 9449 section 5).
    InvalidDpopProof,
    /// The request object is invalid (RFC 9101 section 6.3).
    InvalidRequestObject,
    /// No user matches the hint of a backchannel authentication request (CIBA section 13).
    UnknownUserId,
    /// The binding message is too long or holds characters outside the allowed set (CIBA
    /// section 13).
    InvalidBindingMessage,
    /// The user's account is not linked to the identity provider whose tokens are asked for.
    NotLinked,
    /// The identity provider's tokens of the user are not kept, or expired and were not
    /// refreshed.
    ProviderTokenExpired,
    /// The resource server grants nothing asked for (UMA 2.0 Grant section 3.3.6).
    RequestDenied,
    /// The resource a resource server addresses does not exist (UMA 2.0 Federated
    /// Authorization section 3.2.1).
    NotFound,
}

impl OAuthErrorKind {
    /// Whether the request's writes are kept with the error: a poll that goes on as usual keeps
    /// the poll time, expired provider tokens stay cleared.
    pub const fn keeps_writes(self) -> bool {
        matches!(
            self,
            Self::AuthorizationPending | Self::SlowDown | Self::ProviderTokenExpired
        )
    }

    /// The `error` value of the response.
    pub const fn code(self) -> &'static str {
        match self {
            Self::InvalidRequest => "invalid_request",
            Self::InvalidClient => "invalid_client",
            Self::InvalidGrant => "invalid_grant",
            Self::UnauthorizedClient => "unauthorized_client",
            Self::UnsupportedGrantType => "unsupported_grant_type",
            Self::UnsupportedResponseType => "unsupported_response_type",
            Self::InvalidScope => "invalid_scope",
            Self::AccessDenied => "access_denied",
            Self::LoginRequired => "login_required",
            Self::InteractionRequired => "interaction_required",
            Self::ConsentRequired => "consent_required",
            Self::UnmetAuthenticationRequirements => "unmet_authentication_requirements",
            Self::RequestNotSupported => "request_not_supported",
            Self::RequestUriNotSupported => "request_uri_not_supported",
            Self::InvalidRequestUri => "invalid_request_uri",
            Self::InvalidTarget => "invalid_target",
            Self::AuthorizationPending => "authorization_pending",
            Self::SlowDown => "slow_down",
            Self::ExpiredToken => "expired_token",
            Self::InvalidToken => "invalid_token",
            Self::InsufficientScope => "insufficient_scope",
            Self::ServerError => "server_error",
            Self::TemporarilyUnavailable => "temporarily_unavailable",
            Self::InvalidClientMetadata => "invalid_client_metadata",
            Self::InvalidRedirectUri => "invalid_redirect_uri",
            Self::InvalidDpopProof => "invalid_dpop_proof",
            Self::InvalidRequestObject => "invalid_request_object",
            Self::UnknownUserId => "unknown_user_id",
            Self::InvalidBindingMessage => "invalid_binding_message",
            Self::NotLinked => "not_linked",
            Self::ProviderTokenExpired => "token_expired",
            Self::RequestDenied => "request_denied",
            Self::NotFound => "not_found",
        }
    }
}

impl OAuthError {
    pub fn kind(&self) -> OAuthErrorKind {
        self.reason.kind()
    }

    pub fn reason(&self) -> &Reason {
        &self.reason
    }

    /// Whether the request's writes are kept with the error: those of kinds that keep them,
    /// and revocations the error answers with.
    pub fn keeps_writes(&self) -> bool {
        self.kind().keeps_writes() || self.reason.revokes()
    }

    /// The `error_description` value of the response.
    pub fn description(&self) -> String {
        self.reason.to_string()
    }
}

impl From<Reason> for OAuthError {
    fn from(reason: Reason) -> Self {
        Self { reason }
    }
}

impl fmt::Display for OAuthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.kind().code(), self.reason)
    }
}

impl Error for OAuthError {}

/// Storage failures are logged here and reach clients without details.
impl From<StorageError> for OAuthError {
    fn from(err: StorageError) -> Self {
        if err.is_unavailable() {
            tracing::warn!(error = %err, "storage unavailable");
            Reason::StorageUnavailable.into()
        } else if err.is_retryable() {
            Reason::ConcurrentRequest.into()
        } else {
            tracing::error!(error = %err, "storage failure");
            Reason::Internal.into()
        }
    }
}

/// Mapper failures are logged here, naming the mapper, and reach clients without details.
impl From<MapperError> for OAuthError {
    fn from(err: MapperError) -> Self {
        tracing::error!(error = %err, "protocol mapper failure");
        Reason::MapperFailed.into()
    }
}

impl From<CryptoError> for OAuthError {
    fn from(err: CryptoError) -> Self {
        tracing::error!(error = %err, "crypto failure");
        Reason::Internal.into()
    }
}

pub type OAuthResult<T> = Result<T, OAuthError>;
