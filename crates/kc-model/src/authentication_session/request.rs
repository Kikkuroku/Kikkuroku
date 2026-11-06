use std::collections::BTreeSet;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use url::Url;

use super::RequestedAction;
use crate::acr::RequestedAcr;
use crate::names::{Alias, ClientIdentifier, Locale, ResourceIndicator};
use crate::realm::SignatureAlgorithm;
use crate::saml_request::SamlAuthnRequest;
use crate::{UserId, serde_util};

/// A client's validated request to sign a user in: what the login asks of the user, and what
/// the protocol of the request asks of the answer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorizationRequest {
    pub protocol: ProtocolRequest,
    pub prompt: BTreeSet<Prompt>,
    #[serde(with = "serde_util::option_secs")]
    pub max_age: Option<Duration>,
    pub login_hint: Option<String>,
    /// From `acr_values` and the `acr` claim of `claims`; a login falls back to the client's
    /// default values.
    pub acr: RequestedAcr,
    pub ui_locales: Vec<Locale>,
    /// The identity provider to sign in with (`kc_idp_hint`).
    pub idp_hint: Option<Alias>,
    /// The required action the client asks the signed-in user to go through (`kc_action`).
    #[serde(default)]
    pub action: Option<RequestedAction>,
    /// The user the client's `id_token_hint` names: the one it believes is signed in.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id_token_subject: Option<UserId>,
}

/// What a request asks of the answer, by its protocol.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProtocolRequest {
    OpenIdConnect(OidcRequest),
    Saml(SamlAuthnRequest),
}

/// A validated authorization request (RFC 6749 4.1.1, OpenID Connect Core 3.1.2.1): where and
/// how the authorization response goes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OidcRequest {
    pub redirect_uri: Url,
    #[serde(default)]
    pub redirect_uri_source: RedirectUriSource,
    /// The `scope` parameter as sent.
    pub scope: Option<String>,
    pub state: Option<String>,
    pub nonce: Option<String>,
    /// PKCE `S256` challenge.
    pub code_challenge: Option<String>,
    pub response_mode: ResponseMode,
    /// The thumbprint of the DPoP key the code is bound to (`dpop_jkt`, RFC 9449 section 10).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dpop_jkt: Option<String>,
    /// Set when the response comes as a signed JWT (JARM, a `*.jwt` response mode).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response_jwt: Option<ResponseSigning>,
    /// The resources (RFC 8707) the client asked for (`resource`).
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub resources: BTreeSet<ResourceIndicator>,
}

/// Who a JWT-secured authorization response (JARM) is addressed to and what signs it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResponseSigning {
    pub audience: ClientIdentifier,
    /// The realm's algorithm when absent.
    pub algorithm: Option<SignatureAlgorithm>,
}

impl AuthorizationRequest {
    /// A request of `protocol` that asks nothing of the login.
    #[must_use]
    pub fn new(protocol: ProtocolRequest) -> Self {
        Self {
            protocol,
            prompt: BTreeSet::new(),
            max_age: None,
            login_hint: None,
            acr: RequestedAcr::Unspecified,
            ui_locales: Vec::new(),
            idp_hint: None,
            action: None,
            id_token_subject: None,
        }
    }

    /// An OpenID Connect request answered at `redirect_uri` that asks nothing else.
    #[must_use]
    pub fn openid_connect(redirect_uri: Url) -> Self {
        Self::new(ProtocolRequest::OpenIdConnect(OidcRequest::new(
            redirect_uri,
        )))
    }

    /// The OpenID Connect part of an OpenID Connect request.
    pub fn oidc(&self) -> Option<&OidcRequest> {
        match &self.protocol {
            ProtocolRequest::OpenIdConnect(oidc) => Some(oidc),
            ProtocolRequest::Saml(_) => None,
        }
    }

    /// The SAML part of a SAML request.
    pub fn saml(&self) -> Option<&SamlAuthnRequest> {
        match &self.protocol {
            ProtocolRequest::Saml(saml) => Some(saml),
            ProtocolRequest::OpenIdConnect(_) => None,
        }
    }

    /// This request with its OpenID Connect part changed by `change`; requests of other
    /// protocols stay as they are.
    #[must_use]
    pub fn with_oidc(self, change: impl FnOnce(OidcRequest) -> OidcRequest) -> Self {
        Self {
            protocol: match self.protocol {
                ProtocolRequest::OpenIdConnect(oidc) => {
                    ProtocolRequest::OpenIdConnect(change(oidc))
                }
                other @ ProtocolRequest::Saml(_) => other,
            },
            ..self
        }
    }

    /// The OpenID Connect `scope` as sent; none for other protocols.
    pub fn scope(&self) -> Option<&str> {
        self.oidc().and_then(|oidc| oidc.scope.as_deref())
    }

    /// Where the login leads back to the client: the redirect URI or the assertion consumer.
    pub fn return_url(&self) -> &Url {
        match &self.protocol {
            ProtocolRequest::OpenIdConnect(oidc) => &oidc.redirect_uri,
            ProtocolRequest::Saml(saml) => &saml.consumer,
        }
    }
}

impl From<OidcRequest> for AuthorizationRequest {
    fn from(request: OidcRequest) -> Self {
        Self::new(ProtocolRequest::OpenIdConnect(request))
    }
}

impl From<SamlAuthnRequest> for AuthorizationRequest {
    fn from(request: SamlAuthnRequest) -> Self {
        Self::new(ProtocolRequest::Saml(request))
    }
}

impl OidcRequest {
    #[must_use]
    pub fn new(redirect_uri: Url) -> Self {
        Self {
            redirect_uri,
            redirect_uri_source: RedirectUriSource::default(),
            scope: None,
            state: None,
            nonce: None,
            code_challenge: None,
            response_mode: ResponseMode::default(),
            dpop_jkt: None,
            response_jwt: None,
            resources: BTreeSet::new(),
        }
    }
}

/// Where an authorization request's redirect URI came from, which decides whether the token
/// request has to name it again (RFC 6749 section 4.1.3).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RedirectUriSource {
    /// The request named it, so the token request names it too.
    #[default]
    Requested,
    /// The request named none, and the client's only registered one stands in.
    Registered,
}

/// How the authorization response reaches the client (OAuth 2.0 Multiple Response Types,
/// Form Post Response Mode).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResponseMode {
    #[default]
    Query,
    Fragment,
    FormPost,
}

#[cfg_attr(feature = "openapi", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Prompt {
    /// Fail instead of showing any page.
    None,
    /// Authenticate again even with a live session.
    Login,
    Consent,
    SelectAccount,
    /// Show the registration form (Initiating User Registration via OpenID Connect 1.0).
    Create,
}
