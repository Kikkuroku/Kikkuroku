mod display;
mod kind;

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
    /// A `code_challenge` that is no SHA-256 digest in base64url.
    InvalidCodeChallenge,
    /// A `dpop_jkt` that is no SHA-256 thumbprint in base64url.
    InvalidDpopJkt,
    /// An authorization request parameter over its limit.
    ParameterTooLong(&'static str),
    /// An authorization request whose parameters are too large together.
    RequestTooLarge,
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
    /// A backchannel authentication request of the client for a user who has not decided
    /// its earlier one yet.
    AuthenticationRequestPending,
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

    /// The identity provider whose tokens are asked for is unknown or disabled.
    UnknownIdentityProvider,
    PublicClientProviderTokens,
    /// The client may not retrieve the identity provider's tokens.
    ProviderTokensNotAllowed,
    /// The token is neither issued to nor meant for the client.
    ClientOutsideAudience,
    /// The user's account is not linked to the identity provider.
    NotLinked,
    /// The identity provider's tokens of the user are not kept, or expired and were not
    /// refreshed.
    ProviderTokenExpired,
    /// The identity provider did not refresh the user's tokens.
    ProviderUnavailable,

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
    AssertionNotYetValid,
    AssertionIssuedInFuture,
    AssertionTooOld,
    AssertionLivesTooLong,
    AssertionReplayed,
    RemoteKeysUnsupported,
    RemoteKeysUnavailable,

    InvalidRefreshToken,
    /// A rotated refresh token was presented again: the client's part of the session ended.
    StaleRefreshToken,
    SessionExpired,
    UserInactive,
    TokenRevoked,
    InvalidCode,
    /// A redeemed code came again: the refresh tokens it issued are revoked.
    ReplayedCode,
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

    /// The audience of a `uma-ticket` grant is no client acting as resource server.
    NotResourceServer,
    /// A `permission` parameter that does not parse.
    MalformedPermission(String),
    /// Resources the resource server does not have, as asked for.
    UnknownResources(Vec<String>),
    /// Scopes the resource server does not have, as asked for.
    UnknownResourceScopes(Vec<String>),
    /// The resource server granted nothing asked for.
    RequestDenied,

    /// The bearer token is not of a resource server's service account allowed to register
    /// resources.
    ResourceRegistrationRefused,
    /// The resource server has a resource of this name already.
    ResourceExists(String),
    UnknownResourceSet,
    MalformedResourceSet,
    MalformedResourceQuery,

    InvalidToken,
    OpenIdScopeRequired,

    NoSigningKey,
    /// A custom protocol mapper failed; the log names it.
    MapperFailed,
    /// The client asks for encrypted content but publishes no key it can be encrypted for.
    NoClientEncryptionKey,
    Internal,
    ConcurrentRequest,
    /// The storage cannot be reached or is failing over.
    StorageUnavailable,
}
