use std::fmt;

use super::OAuthErrorKind;
use crate::vocabulary::ciba;

const LIST_SEPARATOR: &str = ", ";

/// Why a request failed; determines the error kind and description.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Reason {
    RepeatedParameter(String),
    MissingParameter(&'static str),
    UnsupportedAuthorizationScheme,
    MultipleClientAuthentications,
    ClientIdMismatch,
    UnsupportedAssertionType,
    MalformedForm,
    MissingBearerToken,
    UnregisteredRedirectUri,
    /// The login answers a request of another protocol.
    NotOpenIdConnect,
    UnsupportedResponseMode,
    MissingCodeChallenge,
    UnsupportedChallengeMethod,
    InvalidPrompt,
    InvalidMaxAge,
    InvalidClaims,
    UnsupportedResponseType,
    RequestObjectUnsupported,
    RequestUriUnsupported,
    RequestUriInPushedRequest,
    InvalidRequestUri,
    PushedRequestRequired,
    AuthorizationPending,
    SlowDown,
    ExpiredDeviceCode,
    DeviceClientMismatch,
    /// A backchannel authentication request with a `user_code`.
    UserCodeUnsupported,
    /// A backchannel authentication request naming its user by `id_token_hint` or
    /// `login_hint_token`.
    UnsupportedUserHint,
    /// A backchannel authentication request without the `openid` scope.
    BackchannelWithoutOpenId,
    InvalidRequestedExpiry,
    InvalidBindingMessage,
    /// A backchannel authentication request in, or for, the ping delivery mode.
    /// A ping mode request without `client_notification_token`.
    NotificationTokenRequired,
    /// A poll mode request with `client_notification_token`.
    NotificationTokenInPollMode,
    /// A ping mode client without a notification endpoint.
    NotificationEndpointMissing,
    /// A `client_notification_token` that is no bearer token or too long.
    InvalidNotificationToken,
    PublicClientBackchannel,
    /// No enabled user matches the `login_hint`.
    UnknownUser,
    /// The user's authentication device could not be told about the request.
    AuthenticationChannelUnavailable,
    /// An unknown, used or expired `auth_req_id`.
    ExpiredAuthenticationRequest,
    AuthenticationRequestClientMismatch,
    /// The authentication device's answer is not a known status.
    InvalidChannelResponse,
    UnsupportedTokenType,
    InvalidSubjectToken,
    SubjectTokenNotForClient,
    /// A subject token of a delegation (`act` or `may_act`) in an exchange without an actor.
    DelegatedSubjectToken,
    InvalidActorToken,
    ActorTokenNotForClient,
    /// The subject token's `may_act` does not name the actor and the client.
    ActorNotAllowed,
    /// An exchange with both an `actor_token` and a `requested_subject`.
    DelegationWithImpersonation,
    /// Delegation scopes asked for without exactly one delegate.
    InvalidDelegation,
    /// Delegation scopes asked for by a client that does not ask for consent.
    DelegationWithoutConsent,
    /// The delegate is unknown, disabled, the user, or may not act for the user.
    DelegateRefused,
    /// Requested audiences the client's token would not have.
    AudienceNotAvailable(Vec<String>),
    /// A refresh token asked for without an online session to bind it to.
    RefreshNeedsOnlineSession,
    /// `offline_access` in an exchange for a refresh token.
    OfflineAccessExchange,
    /// The user has not consented to all scopes the exchange grants.
    ExchangeConsentMissing,
    /// The user has not consented to all scopes an assertion grant asks for.
    AssertionConsentMissing,
    /// An assertion presented as authorization grant (RFC 7523) that the realm does not take.
    InvalidGrantAssertion(&'static str),
    /// A public client asked for a grant only confidential clients use.
    PublicClientGrant,
    /// A registration policy refuses the request.
    RegistrationRefused(String),
    InvalidDpopProof(&'static str),
    /// The client authenticates with a TLS client certificate, and the request has none.
    ClientCertificateRequired,
    /// The TLS client certificate is not from a trusted authority.
    UntrustedClientCertificate,
    /// The TLS client certificate does not name or belong to the client.
    ClientCertificateMismatch,
    /// The client's tokens are bound to its TLS client certificate, and the request has none
    /// or another one.
    CertificateBindingMismatch,
    InvalidRequestObject(&'static str),
    /// A client policy refuses the request.
    PolicyViolation(&'static str),
    /// The client sends authorization requests only as request objects.
    RequestObjectRequired,
    /// A subject token bound to a key of another client.
    ForeignBoundSubjectToken,
    InvalidInitialAccessToken,
    InvalidRegistrationToken,
    InvalidClientMetadata(String),
    InvalidRedirectUri(String),
    /// The client may not exchange tokens for other users.
    ImpersonationDisabled,
    /// The actor may not act for the requested subject, or there is no such subject.
    ImpersonationRefused,
    InvalidAudience,
    /// A `resource` that is not an absolute URI without a fragment.
    InvalidResource,
    /// Resources the client may not ask for.
    ResourcesNotAllowed(Vec<String>),
    /// Resources beyond those the grant is for.
    ResourcesOutsideGrant(Vec<String>),
    LoginRequired,
    InteractionRequired,
    ConsentRequired,
    AccessDenied,
    UnmetAuthenticationRequirements,

    InvalidIdTokenHint,
    /// `kc_action` names no action, or comes with `prompt=none`.
    InvalidAction,
    /// A back-channel logout request from an identity provider that the realm does not take.
    InvalidLogoutToken,
    LogoutClientMismatch,
    PostLogoutRedirectWithoutClient,
    PostLogoutRedirectUriMismatch,

    ClientAuthenticationRequired,
    UnknownClient,
    MalformedBasicCredentials,
    InvalidClientCredentials,
    ClientSecretRequired,
    PublicClientCredentials,
    AssertionRequired,
    MalformedAssertion,
    InvalidClientKeys,
    NoMatchingClientKey,
    InvalidAssertionSignature,
    AssertionSubjectMismatch,
    AssertionAudienceMismatch,
    AssertionExpired,
    AssertionReplayed,
    RemoteKeysUnsupported,
    RemoteKeysUnavailable,

    InvalidRefreshToken,
    StaleRefreshToken,
    SessionExpired,
    UserInactive,
    TokenRevoked,
    InvalidCode,
    RedirectUriMismatch,
    PkceRequired,
    MissingCodeVerifier,
    InvalidCodeVerifier,
    UnexpectedCodeVerifier,

    GrantTypeNotAllowed,
    PublicClientCredentialsGrant,
    PublicClientIntrospection,
    TokenNotIssuedToClient,
    NoServiceAccount,
    UnsupportedGrantType,

    UnknownScopes(Vec<String>),
    ScopesOutsideGrant(Vec<String>),

    InvalidToken,
    OpenIdScopeRequired,

    NoSigningKey,
    Internal,
    ConcurrentRequest,
}

impl Reason {
    #[expect(clippy::too_many_lines, reason = "one arm per reason")]
    pub const fn kind(&self) -> OAuthErrorKind {
        match self {
            Self::RepeatedParameter(_)
            | Self::MissingParameter(_)
            | Self::UnsupportedAuthorizationScheme
            | Self::MultipleClientAuthentications
            | Self::ClientIdMismatch
            | Self::UnsupportedAssertionType
            | Self::MalformedForm
            | Self::UnregisteredRedirectUri
            | Self::NotOpenIdConnect
            | Self::UnsupportedResponseMode
            | Self::MissingCodeChallenge
            | Self::UnsupportedChallengeMethod
            | Self::InvalidPrompt
            | Self::InvalidMaxAge
            | Self::InvalidClaims
            | Self::RequestUriInPushedRequest
            | Self::PushedRequestRequired
            | Self::UnsupportedTokenType
            | Self::InvalidSubjectToken
            | Self::DelegatedSubjectToken
            | Self::InvalidActorToken
            | Self::ActorNotAllowed
            | Self::DelegationWithImpersonation
            | Self::ForeignBoundSubjectToken
            | Self::PolicyViolation(_)
            | Self::RequestObjectRequired
            | Self::RefreshNeedsOnlineSession
            | Self::OfflineAccessExchange
            | Self::InvalidIdTokenHint
            | Self::InvalidAction
            | Self::InvalidLogoutToken
            | Self::LogoutClientMismatch
            | Self::PostLogoutRedirectWithoutClient
            | Self::PostLogoutRedirectUriMismatch
            | Self::UserCodeUnsupported
            | Self::UnsupportedUserHint
            | Self::BackchannelWithoutOpenId
            | Self::InvalidRequestedExpiry
            | Self::NotificationTokenRequired
            | Self::NotificationTokenInPollMode
            | Self::NotificationEndpointMissing
            | Self::InvalidNotificationToken
            | Self::InvalidChannelResponse => OAuthErrorKind::InvalidRequest,
            Self::InvalidBindingMessage => OAuthErrorKind::InvalidBindingMessage,
            Self::UnknownUser => OAuthErrorKind::UnknownUserId,
            Self::InvalidRequestUri => OAuthErrorKind::InvalidRequestUri,
            Self::InvalidAudience
            | Self::AudienceNotAvailable(_)
            | Self::InvalidResource
            | Self::ResourcesNotAllowed(_)
            | Self::ResourcesOutsideGrant(_) => OAuthErrorKind::InvalidTarget,
            Self::AuthorizationPending => OAuthErrorKind::AuthorizationPending,
            Self::SlowDown => OAuthErrorKind::SlowDown,
            Self::ExpiredDeviceCode | Self::ExpiredAuthenticationRequest => {
                OAuthErrorKind::ExpiredToken
            }
            Self::UnsupportedResponseType => OAuthErrorKind::UnsupportedResponseType,
            Self::RequestObjectUnsupported => OAuthErrorKind::RequestNotSupported,
            Self::RequestUriUnsupported => OAuthErrorKind::RequestUriNotSupported,
            Self::LoginRequired => OAuthErrorKind::LoginRequired,
            Self::InteractionRequired => OAuthErrorKind::InteractionRequired,
            Self::ConsentRequired => OAuthErrorKind::ConsentRequired,
            Self::AccessDenied
            | Self::SubjectTokenNotForClient
            | Self::ActorTokenNotForClient
            | Self::ImpersonationRefused => OAuthErrorKind::AccessDenied,
            Self::UnmetAuthenticationRequirements => {
                OAuthErrorKind::UnmetAuthenticationRequirements
            }
            Self::ClientAuthenticationRequired
            | Self::UnknownClient
            | Self::MalformedBasicCredentials
            | Self::InvalidClientCredentials
            | Self::ClientSecretRequired
            | Self::PublicClientCredentials
            | Self::AssertionRequired
            | Self::MalformedAssertion
            | Self::InvalidClientKeys
            | Self::NoMatchingClientKey
            | Self::InvalidAssertionSignature
            | Self::AssertionSubjectMismatch
            | Self::AssertionAudienceMismatch
            | Self::AssertionExpired
            | Self::AssertionReplayed
            | Self::RemoteKeysUnsupported
            | Self::RemoteKeysUnavailable
            | Self::ClientCertificateRequired
            | Self::UntrustedClientCertificate
            | Self::ClientCertificateMismatch => OAuthErrorKind::InvalidClient,
            Self::InvalidRefreshToken
            | Self::CertificateBindingMismatch
            | Self::StaleRefreshToken
            | Self::SessionExpired
            | Self::UserInactive
            | Self::TokenRevoked
            | Self::InvalidCode
            | Self::RedirectUriMismatch
            | Self::DeviceClientMismatch
            | Self::AuthenticationRequestClientMismatch
            | Self::PkceRequired
            | Self::MissingCodeVerifier
            | Self::InvalidCodeVerifier
            | Self::UnexpectedCodeVerifier
            | Self::InvalidGrantAssertion(_) => OAuthErrorKind::InvalidGrant,
            Self::GrantTypeNotAllowed
            | Self::PublicClientCredentialsGrant
            | Self::PublicClientGrant
            | Self::PublicClientIntrospection
            | Self::TokenNotIssuedToClient
            | Self::NoServiceAccount
            | Self::ImpersonationDisabled
            | Self::PublicClientBackchannel => OAuthErrorKind::UnauthorizedClient,
            Self::UnsupportedGrantType => OAuthErrorKind::UnsupportedGrantType,
            Self::UnknownScopes(_)
            | Self::ScopesOutsideGrant(_)
            | Self::ExchangeConsentMissing
            | Self::AssertionConsentMissing
            | Self::InvalidDelegation
            | Self::DelegationWithoutConsent
            | Self::DelegateRefused => OAuthErrorKind::InvalidScope,
            Self::InvalidClientMetadata(_) => OAuthErrorKind::InvalidClientMetadata,
            Self::InvalidDpopProof(_) => OAuthErrorKind::InvalidDpopProof,
            Self::InvalidRequestObject(_) => OAuthErrorKind::InvalidRequestObject,
            Self::InvalidRedirectUri(_) => OAuthErrorKind::InvalidRedirectUri,
            Self::InvalidToken
            | Self::MissingBearerToken
            | Self::InvalidInitialAccessToken
            | Self::InvalidRegistrationToken => OAuthErrorKind::InvalidToken,
            Self::OpenIdScopeRequired | Self::RegistrationRefused(_) => {
                OAuthErrorKind::InsufficientScope
            }
            Self::NoSigningKey | Self::Internal => OAuthErrorKind::ServerError,
            Self::ConcurrentRequest | Self::AuthenticationChannelUnavailable => {
                OAuthErrorKind::TemporarilyUnavailable
            }
        }
    }
}

impl fmt::Display for Reason {
    #[expect(clippy::too_many_lines, reason = "one arm per reason")]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RepeatedParameter(name) => write!(f, "parameter {name} is repeated"),
            Self::MissingParameter(name) => write!(f, "missing parameter {name}"),
            Self::UnsupportedAuthorizationScheme => f.write_str("unsupported authorization scheme"),
            Self::MultipleClientAuthentications => {
                f.write_str("more than one client authentication method")
            }
            Self::ClientIdMismatch => {
                f.write_str("client_id differs from the authenticated client")
            }
            Self::UnsupportedAssertionType => f.write_str("unsupported client_assertion_type"),
            Self::MalformedForm => {
                f.write_str("expected an application/x-www-form-urlencoded body")
            }
            Self::MissingBearerToken => f.write_str("bearer token required"),
            Self::UnregisteredRedirectUri => f.write_str("redirect_uri is not registered"),
            Self::NotOpenIdConnect => f.write_str("not an OpenID Connect request"),
            Self::UnsupportedResponseMode => f.write_str("unsupported response_mode"),
            Self::MissingCodeChallenge => f.write_str("PKCE code_challenge is required"),
            Self::UnsupportedChallengeMethod => f.write_str("code_challenge_method must be S256"),
            Self::InvalidPrompt => f.write_str("invalid prompt"),
            Self::InvalidMaxAge => f.write_str("invalid max_age"),
            Self::InvalidClaims => {
                f.write_str("claims must be a JSON object with valid acr values")
            }
            Self::UnsupportedResponseType => f.write_str("only response_type=code is supported"),
            Self::RequestObjectUnsupported => f.write_str("request objects are not supported"),
            Self::RequestUriUnsupported => f.write_str("request_uri is not supported"),
            Self::RequestUriInPushedRequest => {
                f.write_str("a pushed request cannot contain request_uri")
            }
            Self::InvalidRequestUri => f.write_str("unknown or expired request_uri"),
            Self::PushedRequestRequired => {
                f.write_str("the client must push its authorization requests")
            }
            Self::AuthorizationPending => f.write_str("the user has not decided yet"),
            Self::SlowDown => f.write_str("polling faster than the interval allows"),
            Self::ExpiredDeviceCode => f.write_str("the device code expired"),
            Self::DeviceClientMismatch => f.write_str("the device code belongs to another client"),
            Self::UserCodeUnsupported => f.write_str("user_code is not supported"),
            Self::UnsupportedUserHint => f.write_str("only login_hint can name the user"),
            Self::BackchannelWithoutOpenId => f.write_str("the scope must contain openid"),
            Self::InvalidRequestedExpiry => {
                f.write_str("requested_expiry must be a positive number of seconds")
            }
            Self::InvalidBindingMessage => write!(
                f,
                "binding_message must be at most {} characters: letters, digits and \"{}\"",
                ciba::BINDING_MESSAGE_MAX_CHARS,
                String::from_iter(ciba::BINDING_MESSAGE_SYMBOLS)
            ),
            Self::NotificationTokenRequired => {
                f.write_str("the ping mode needs a client_notification_token")
            }
            Self::NotificationTokenInPollMode => {
                f.write_str("client_notification_token is only for the ping mode")
            }
            Self::NotificationEndpointMissing => {
                f.write_str("the client has no backchannel notification endpoint")
            }
            Self::InvalidNotificationToken => f.write_str("invalid client_notification_token"),
            Self::PublicClientBackchannel => {
                f.write_str("public clients cannot use backchannel authentication")
            }
            Self::UnknownUser => f.write_str("no enabled user matches login_hint"),
            Self::AuthenticationChannelUnavailable => {
                f.write_str("the user's authentication device cannot be reached")
            }
            Self::ExpiredAuthenticationRequest => f.write_str("the auth_req_id expired"),
            Self::AuthenticationRequestClientMismatch => {
                f.write_str("the auth_req_id belongs to another client")
            }
            Self::InvalidChannelResponse => {
                f.write_str("the status must be SUCCEED, UNAUTHORIZED or CANCELLED")
            }
            Self::UnsupportedTokenType => f.write_str("unsupported token type"),
            Self::InvalidSubjectToken => f.write_str("invalid subject_token"),
            Self::SubjectTokenNotForClient => {
                f.write_str("the client is not an audience of the subject token")
            }
            Self::InvalidAudience => f.write_str("unknown or disabled audience"),
            Self::InvalidResource => {
                f.write_str("resource must be an absolute URI without a fragment")
            }
            Self::ResourcesNotAllowed(resources) => write!(
                f,
                "resource not allowed for the client: {}",
                resources.join(LIST_SEPARATOR)
            ),
            Self::ResourcesOutsideGrant(resources) => write!(
                f,
                "resource outside the original grant: {}",
                resources.join(LIST_SEPARATOR)
            ),
            Self::DelegatedSubjectToken => {
                f.write_str("subject tokens with act or may_act need an actor_token")
            }
            Self::InvalidActorToken => f.write_str("invalid actor_token"),
            Self::ActorTokenNotForClient => f.write_str(
                "the actor token was neither issued to the client nor is it an audience",
            ),
            Self::ActorNotAllowed => {
                f.write_str("the subject token's may_act does not allow the actor")
            }
            Self::DelegationWithImpersonation => {
                f.write_str("actor_token and requested_subject exclude each other")
            }
            Self::InvalidDelegation => f.write_str("delegation scopes name exactly one delegate"),
            Self::DelegationWithoutConsent => {
                f.write_str("delegation scopes need a client that asks for consent")
            }
            Self::DelegateRefused => f.write_str("the delegate may not act for the user"),
            Self::ForeignBoundSubjectToken => {
                f.write_str("the sender-constrained subject token was issued to another client")
            }
            Self::AudienceNotAvailable(audiences) => write!(
                f,
                "requested audience not available: {}",
                audiences.join(LIST_SEPARATOR)
            ),
            Self::RefreshNeedsOnlineSession => {
                f.write_str("a refresh token needs the online session of the subject token")
            }
            Self::OfflineAccessExchange => {
                f.write_str("offline_access cannot be exchanged for a refresh token")
            }
            Self::ExchangeConsentMissing => {
                f.write_str("the user has not consented to the exchanged scopes")
            }
            Self::AssertionConsentMissing => {
                f.write_str("the user has not consented to the requested scopes")
            }
            Self::PublicClientGrant => f.write_str("public clients cannot use this grant"),
            Self::InvalidInitialAccessToken => {
                f.write_str("unknown, expired or used up initial access token")
            }
            Self::InvalidRegistrationToken => f.write_str("invalid registration access token"),
            Self::InvalidClientMetadata(reason)
            | Self::InvalidRedirectUri(reason)
            | Self::RegistrationRefused(reason) => f.write_str(reason),
            Self::InvalidDpopProof(reason)
            | Self::InvalidRequestObject(reason)
            | Self::InvalidGrantAssertion(reason)
            | Self::PolicyViolation(reason) => f.write_str(reason),
            Self::RequestObjectRequired => {
                f.write_str("the client sends authorization requests as request objects only")
            }
            Self::ClientCertificateRequired => {
                f.write_str("the client authenticates with a TLS client certificate")
            }
            Self::UntrustedClientCertificate => {
                f.write_str("the TLS client certificate is not from a trusted authority")
            }
            Self::ClientCertificateMismatch => {
                f.write_str("the TLS client certificate does not belong to the client")
            }
            Self::CertificateBindingMismatch => f.write_str(
                "the request lacks the TLS client certificate the client's tokens are bound to",
            ),
            Self::ImpersonationDisabled => f.write_str("the client may not act for other users"),
            Self::ImpersonationRefused => f.write_str("impersonation is not allowed"),
            Self::LoginRequired => f.write_str("the user must sign in"),
            Self::InteractionRequired => f.write_str("the user must interact"),
            Self::ConsentRequired => f.write_str("the user must consent"),
            Self::AccessDenied => f.write_str("access denied"),
            Self::UnmetAuthenticationRequirements => {
                f.write_str("the requested level of authentication cannot be reached")
            }
            Self::InvalidIdTokenHint => f.write_str("invalid id_token_hint"),
            Self::InvalidAction => f.write_str("invalid kc_action"),
            Self::InvalidLogoutToken => f.write_str("invalid logout_token"),
            Self::LogoutClientMismatch => {
                f.write_str("client_id differs from the client the ID token was issued to")
            }
            Self::PostLogoutRedirectWithoutClient => {
                f.write_str("post_logout_redirect_uri requires client_id or id_token_hint")
            }
            Self::PostLogoutRedirectUriMismatch => {
                f.write_str("post_logout_redirect_uri is not registered for the client")
            }
            Self::ClientAuthenticationRequired => f.write_str("client authentication required"),
            Self::UnknownClient => f.write_str("unknown client"),
            Self::MalformedBasicCredentials => f.write_str("malformed basic credentials"),
            Self::InvalidClientCredentials => f.write_str("invalid client credentials"),
            Self::ClientSecretRequired => f.write_str("client secret required"),
            Self::PublicClientCredentials => {
                f.write_str("public clients do not present credentials")
            }
            Self::AssertionRequired => f.write_str("client assertion required"),
            Self::MalformedAssertion => f.write_str("malformed client assertion"),
            Self::InvalidClientKeys => f.write_str("the client's JWK Set is invalid"),
            Self::NoMatchingClientKey => f.write_str("no matching client key"),
            Self::InvalidAssertionSignature => f.write_str("invalid client assertion signature"),
            Self::AssertionSubjectMismatch => {
                f.write_str("client assertion issuer and subject must be the client")
            }
            Self::AssertionAudienceMismatch => f.write_str("client assertion audience mismatch"),
            Self::AssertionExpired => f.write_str("client assertion expired"),
            Self::AssertionReplayed => f.write_str("client assertion replayed"),
            Self::RemoteKeysUnsupported => f.write_str("remote JWK Sets are not supported"),
            Self::RemoteKeysUnavailable => f.write_str("the client's JWK Set is unavailable"),
            Self::InvalidRefreshToken => f.write_str("invalid refresh token"),
            Self::StaleRefreshToken => f.write_str("stale refresh token"),
            Self::SessionExpired => f.write_str("session expired"),
            Self::UserInactive => f.write_str("user disabled or deleted"),
            Self::TokenRevoked => f.write_str("token revoked"),
            Self::InvalidCode => f.write_str("invalid authorization code"),
            Self::RedirectUriMismatch => f.write_str("redirect_uri mismatch"),
            Self::PkceRequired => f.write_str("PKCE is required"),
            Self::MissingCodeVerifier => f.write_str("missing code_verifier"),
            Self::InvalidCodeVerifier => f.write_str("invalid code_verifier"),
            Self::UnexpectedCodeVerifier => f.write_str("code_verifier without a code challenge"),
            Self::GrantTypeNotAllowed => f.write_str("the client may not use this grant type"),
            Self::PublicClientCredentialsGrant => {
                f.write_str("public clients cannot use client credentials")
            }
            Self::NoServiceAccount => f.write_str("the client has no service account"),
            Self::PublicClientIntrospection => f.write_str("public clients cannot introspect"),
            Self::TokenNotIssuedToClient => f.write_str("the token was issued to another client"),
            Self::UnsupportedGrantType => f.write_str("unsupported grant type"),
            Self::UnknownScopes(scopes) => {
                write!(f, "unknown scope: {}", scopes.join(LIST_SEPARATOR))
            }
            Self::ScopesOutsideGrant(scopes) => {
                write!(
                    f,
                    "scope outside the original grant: {}",
                    scopes.join(LIST_SEPARATOR)
                )
            }
            Self::InvalidToken => f.write_str("invalid token"),
            Self::OpenIdScopeRequired => f.write_str("the token lacks the openid scope"),
            Self::NoSigningKey => f.write_str("no active key for the signature algorithm"),
            Self::Internal => f.write_str("internal error"),
            Self::ConcurrentRequest => f.write_str("concurrent request, retry"),
        }
    }
}
