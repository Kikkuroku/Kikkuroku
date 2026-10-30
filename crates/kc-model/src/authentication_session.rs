use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::str::FromStr;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use url::Url;

use crate::acr::{RequestedAcr, RequestedLevel};
use crate::assurance::Assurance;
use crate::context::{RealmContext, impl_realm_scoped};
use crate::credential::CredentialKind;
use crate::ids::{AuthenticationSessionId, ClientId, FlowStepId, RealmId, TenantId, UserId};
use crate::names::{Alias, ClientIdentifier, Locale, ResourceIndicator};
use crate::realm::SignatureAlgorithm;
use crate::saml_request::SamlAuthnRequest;
use crate::secret::{Secret, SecretHash};
use crate::vocabulary::{action_status, separator};
use crate::{SecretMap, StringMap, Timestamp, ValidationError, serde_util};

/// A login in progress: one client's request in one browser, until it yields the client's
/// answer or expires. Storage treats it as missing once `expires_at` passed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthenticationSession {
    pub id: AuthenticationSessionId,
    pub tenant_id: TenantId,
    pub realm_id: RealmId,
    /// Hash of the secret in the browser's cookie; requests without it cannot continue the
    /// session.
    pub browser: SecretHash,
    pub client_id: ClientId,
    pub request: AuthorizationRequest,
    /// The level the login has to reach, from the request's `acr` values.
    pub requested_level: Option<RequestedLevel>,
    pub progress: FlowProgress,
    /// What the steps that ran so far proved: levels reached and methods used.
    pub assurance: Assurance,
    /// The user once an authenticator identified them.
    pub user_id: Option<UserId>,
    /// Required actions the user still has to complete in this session.
    pub required_actions: BTreeSet<Alias>,
    pub notes: StringMap,
    /// Notes holding secrets, such as a code generator's seed before it is registered.
    #[serde(default)]
    pub secret_notes: SecretMap,
    /// Notes the user session the login ends in takes.
    #[serde(default)]
    pub user_session_notes: StringMap,
    pub created_at: Timestamp,
    pub expires_at: Timestamp,
    /// Incremented by storage on every update; updating a stale version fails.
    pub version: u64,
}

impl AuthenticationSession {
    #[must_use]
    pub fn new(
        id: AuthenticationSessionId,
        realm: RealmContext,
        browser: SecretHash,
        client_id: ClientId,
        request: AuthorizationRequest,
        created_at: Timestamp,
        expires_at: Timestamp,
    ) -> Self {
        Self {
            id,
            tenant_id: realm.tenant_id(),
            realm_id: realm.realm_id(),
            browser,
            client_id,
            request,
            requested_level: None,
            progress: FlowProgress::default(),
            assurance: Assurance::default(),
            user_id: None,
            required_actions: BTreeSet::new(),
            notes: StringMap::new(),
            secret_notes: SecretMap::new(),
            user_session_notes: StringMap::new(),
            created_at,
            expires_at,
            version: 0,
        }
    }

    #[must_use]
    pub fn with_requested_level(self, requested_level: Option<RequestedLevel>) -> Self {
        Self {
            requested_level,
            ..self
        }
    }

    /// The session keeping `secret` as its secret note `key`.
    #[must_use]
    pub fn with_secret_note(self, key: impl Into<String>, secret: Secret) -> Self {
        Self {
            secret_notes: self
                .secret_notes
                .into_iter()
                .chain([(key.into(), secret)])
                .collect(),
            ..self
        }
    }

    /// The session without its secret note `key`.
    #[must_use]
    pub fn without_secret_note(self, key: &str) -> Self {
        Self {
            secret_notes: self
                .secret_notes
                .into_iter()
                .filter(|(existing, _)| existing != key)
                .collect(),
            ..self
        }
    }

    pub fn is_expired(&self, now: Timestamp) -> bool {
        now >= self.expires_at
    }
}

impl_realm_scoped!(AuthenticationSession => AuthenticationSession);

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

/// A required action a client asks for (an application-initiated action): `kc_action=alias`,
/// or `kc_action=alias:parameter` for actions that take one (e.g. the identity provider to
/// link).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct RequestedAction {
    pub alias: Alias,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parameter: Option<String>,
}

impl RequestedAction {
    pub const fn new(alias: Alias) -> Self {
        Self {
            alias,
            parameter: None,
        }
    }

    #[must_use]
    pub fn with_parameter(self, parameter: impl Into<String>) -> Self {
        Self {
            parameter: Some(parameter.into()),
            ..self
        }
    }
}

/// As the client asks for it.
impl fmt::Display for RequestedAction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.parameter {
            Some(parameter) => write!(
                f,
                "{}{}{parameter}",
                self.alias,
                separator::ACTION_PARAMETER
            ),
            None => write!(f, "{}", self.alias),
        }
    }
}

impl FromStr for RequestedAction {
    type Err = ValidationError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        let (alias, parameter) = match raw.split_once(separator::ACTION_PARAMETER) {
            Some((alias, parameter)) => (alias, Some(parameter.to_owned())),
            None => (raw, None),
        };
        Ok(Self {
            alias: Alias::parse(alias)?,
            parameter: parameter.filter(|parameter| !parameter.is_empty()),
        })
    }
}

/// How an application-initiated action ended, as the client is told (`kc_action_status`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionStatus {
    Success,
    /// The user declined it.
    Cancelled,
    /// It cannot run: unknown, disabled, not for applications to ask for, or not applicable.
    Error,
}

impl ActionStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Success => action_status::SUCCESS,
            Self::Cancelled => action_status::CANCELLED,
            Self::Error => action_status::ERROR,
        }
    }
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

/// Where a session is in its authentication flow.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlowProgress {
    pub statuses: BTreeMap<FlowStepId, StepStatus>,
    /// The step whose page is shown, when the flow waits for the user.
    pub current: Option<FlowStepId>,
    /// The kinds of credentials the user proved to have in this session.
    #[serde(default)]
    pub verified: BTreeSet<CredentialKind>,
    /// The alternative the user chose to authenticate with instead ("try another way"); the
    /// flow tries it before the other alternatives of its level.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chosen: Option<FlowStepId>,
}

impl FlowProgress {
    #[must_use]
    pub fn with_status(self, step: FlowStepId, status: StepStatus) -> Self {
        Self {
            statuses: self
                .statuses
                .into_iter()
                .filter(|(existing, _)| *existing != step)
                .chain([(step, status)])
                .collect(),
            ..self
        }
    }

    #[must_use]
    pub fn waiting_at(self, step: Option<FlowStepId>) -> Self {
        Self {
            current: step,
            ..self
        }
    }

    /// The progress once the user chose the alternative `step`; `within`, the step and the
    /// steps of its sub-flow, run again from the start.
    #[must_use]
    pub fn choosing(self, step: FlowStepId, within: &BTreeSet<FlowStepId>) -> Self {
        Self {
            statuses: self
                .statuses
                .into_iter()
                .filter(|(id, _)| !within.contains(id))
                .collect(),
            chosen: Some(step),
            ..self
        }
    }

    #[must_use]
    pub fn with_verified(self, kind: CredentialKind) -> Self {
        Self {
            verified: self.verified.into_iter().chain([kind]).collect(),
            ..self
        }
    }

    pub fn status(&self, step: FlowStepId) -> Option<StepStatus> {
        self.statuses.get(&step).copied()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StepStatus {
    Success,
    Failed,
    /// Waiting for the user's answer to the step's page.
    Challenged,
    /// Tried without success; the flow moved on.
    Attempted,
    Skipped,
    /// Not configured for the user; a required action sets it up.
    SetupRequired,
    ConditionTrue,
    ConditionFalse,
}

impl StepStatus {
    /// The step does not run again.
    pub const fn is_processed(self) -> bool {
        matches!(
            self,
            Self::Success | Self::Failed | Self::Skipped | Self::SetupRequired
        )
    }

    pub const fn is_satisfied(self) -> bool {
        matches!(self, Self::Success | Self::SetupRequired)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vocabulary::required_action::{DELETE_CREDENTIAL, UPDATE_PASSWORD};

    #[test]
    fn requested_actions_read_as_they_are_written() {
        let alias = Alias::parse(DELETE_CREDENTIAL).unwrap();
        let parameter = CredentialKind::Otp.as_str();
        let with_parameter = RequestedAction::new(alias.clone()).with_parameter(parameter);
        let without = RequestedAction::new(Alias::parse(UPDATE_PASSWORD).unwrap());
        for action in [with_parameter, without] {
            assert_eq!(
                action.to_string().parse::<RequestedAction>().unwrap(),
                action
            );
        }
        assert_eq!(
            RequestedAction::new(alias)
                .with_parameter(parameter)
                .to_string(),
            [DELETE_CREDENTIAL, parameter].join(&separator::ACTION_PARAMETER.to_string())
        );
    }
}
