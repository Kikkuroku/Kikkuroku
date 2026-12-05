use std::fmt;

use super::Reason;
use crate::vocabulary::ciba;

const LIST_SEPARATOR: &str = ", ";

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
            Self::InvalidCodeChallenge => {
                f.write_str("code_challenge must be a base64url SHA-256 digest")
            }
            Self::InvalidDpopJkt => f.write_str("dpop_jkt must be a base64url SHA-256 thumbprint"),
            Self::ParameterTooLong(name) => write!(f, "parameter {name} is too long"),
            Self::RequestTooLarge => f.write_str("the request is too large"),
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
            Self::AuthenticationRequestPending => {
                f.write_str("the user has not decided the client's earlier request yet")
            }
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
            Self::UnknownIdentityProvider => f.write_str("unknown identity provider"),
            Self::PublicClientProviderTokens => {
                f.write_str("public clients cannot retrieve identity provider tokens")
            }
            Self::ProviderTokensNotAllowed => {
                f.write_str("the client may not retrieve this identity provider's tokens")
            }
            Self::ClientOutsideAudience => {
                f.write_str("the token is neither issued to nor meant for the client")
            }
            Self::NotLinked => f.write_str("the account is not linked to the identity provider"),
            Self::ProviderTokenExpired => f.write_str("the identity provider's tokens are expired"),
            Self::ProviderUnavailable => {
                f.write_str("the identity provider did not refresh the tokens")
            }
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
            Self::AssertionNotYetValid => f.write_str("client assertion not yet valid"),
            Self::AssertionIssuedInFuture => f.write_str("client assertion issued in the future"),
            Self::AssertionTooOld => f.write_str("client assertion issued too long ago"),
            Self::AssertionLivesTooLong => {
                f.write_str("client assertion without iat expires too late")
            }
            Self::AssertionReplayed => f.write_str("client assertion replayed"),
            Self::RemoteKeysUnsupported => f.write_str("remote JWK Sets are not supported"),
            Self::RemoteKeysUnavailable => f.write_str("the client's JWK Set is unavailable"),
            Self::InvalidRefreshToken => f.write_str("invalid refresh token"),
            Self::StaleRefreshToken => {
                f.write_str("stale refresh token; the session ended for the client")
            }
            Self::SessionExpired => f.write_str("session expired"),
            Self::UserInactive => f.write_str("user disabled or deleted"),
            Self::TokenRevoked => f.write_str("token revoked"),
            Self::InvalidCode => f.write_str("invalid authorization code"),
            Self::ReplayedCode => {
                f.write_str("authorization code used again; the tokens it issued are revoked")
            }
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
            Self::NotResourceServer => {
                f.write_str("the audience is no client acting as resource server")
            }
            Self::MalformedPermission(permission) => {
                write!(f, "malformed permission: {permission}")
            }
            Self::UnknownResources(resources) => {
                write!(f, "unknown resource: {}", resources.join(LIST_SEPARATOR))
            }
            Self::UnknownResourceScopes(scopes) => {
                write!(f, "unknown resource scope: {}", scopes.join(LIST_SEPARATOR))
            }
            Self::RequestDenied => f.write_str("nothing asked for was granted"),
            Self::ResourceRegistrationRefused => f.write_str(
                "only the service account of a resource server allowing it registers resources",
            ),
            Self::ResourceExists(name) => write!(f, "a resource named {name} exists"),
            Self::UnknownResourceSet => f.write_str("no such resource"),
            Self::MalformedResourceSet => f.write_str("the body is not a resource"),
            Self::MalformedResourceQuery => f.write_str("malformed resource query"),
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
            Self::MapperFailed => f.write_str("a protocol mapper failed"),
            Self::NoClientEncryptionKey => f.write_str(
                "the client publishes no key its ID tokens or user info can be encrypted for",
            ),
            Self::Internal => f.write_str("internal error"),
            Self::ConcurrentRequest => f.write_str("concurrent request, retry"),
            Self::StorageUnavailable => f.write_str("temporarily unavailable, retry later"),
        }
    }
}
