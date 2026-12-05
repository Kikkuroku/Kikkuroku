use super::Reason;
use crate::error::OAuthErrorKind;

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
            | Self::InvalidCodeChallenge
            | Self::InvalidDpopJkt
            | Self::ParameterTooLong(_)
            | Self::RequestTooLarge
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
            | Self::UnknownIdentityProvider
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
            | Self::InvalidChannelResponse
            | Self::MalformedPermission(_)
            | Self::ResourceExists(_)
            | Self::MalformedResourceSet
            | Self::MalformedResourceQuery => OAuthErrorKind::InvalidRequest,
            Self::UnknownResourceSet => OAuthErrorKind::NotFound,
            Self::InvalidBindingMessage => OAuthErrorKind::InvalidBindingMessage,
            Self::UnknownUser => OAuthErrorKind::UnknownUserId,
            Self::InvalidRequestUri => OAuthErrorKind::InvalidRequestUri,
            Self::InvalidAudience
            | Self::AudienceNotAvailable(_)
            | Self::InvalidResource
            | Self::ResourcesNotAllowed(_)
            | Self::ResourcesOutsideGrant(_)
            | Self::NotResourceServer
            | Self::UnknownResources(_) => OAuthErrorKind::InvalidTarget,
            Self::RequestDenied => OAuthErrorKind::RequestDenied,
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
            | Self::AuthenticationRequestPending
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
            | Self::AssertionNotYetValid
            | Self::AssertionIssuedInFuture
            | Self::AssertionTooOld
            | Self::AssertionLivesTooLong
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
            | Self::ReplayedCode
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
            | Self::PublicClientBackchannel
            | Self::PublicClientProviderTokens
            | Self::ProviderTokensNotAllowed
            | Self::ClientOutsideAudience => OAuthErrorKind::UnauthorizedClient,
            Self::NotLinked => OAuthErrorKind::NotLinked,
            Self::ProviderTokenExpired => OAuthErrorKind::ProviderTokenExpired,
            Self::UnsupportedGrantType => OAuthErrorKind::UnsupportedGrantType,
            Self::UnknownScopes(_)
            | Self::UnknownResourceScopes(_)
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
            Self::OpenIdScopeRequired
            | Self::RegistrationRefused(_)
            | Self::ResourceRegistrationRefused => OAuthErrorKind::InsufficientScope,
            Self::NoSigningKey
            | Self::MapperFailed
            | Self::NoClientEncryptionKey
            | Self::Internal => OAuthErrorKind::ServerError,
            Self::ConcurrentRequest
            | Self::StorageUnavailable
            | Self::AuthenticationChannelUnavailable
            | Self::ProviderUnavailable => OAuthErrorKind::TemporarilyUnavailable,
        }
    }

    /// Whether answering with this reason revoked something, which has to stay revoked.
    pub const fn revokes(&self) -> bool {
        matches!(self, Self::StaleRefreshToken | Self::ReplayedCode)
    }
}
