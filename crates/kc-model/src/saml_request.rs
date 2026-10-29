use serde::{Deserialize, Serialize};
use url::Url;

use crate::client::{NameIdFormat, SamlBinding};
use crate::names::AcrValue;

/// A validated SAML authentication request (SAML Core 3.4.1): what the login answers, where
/// and how.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SamlAuthnRequest {
    /// The request's `ID`, which the response answers (`InResponseTo`); none for logins the
    /// provider did not ask for.
    pub id: Option<String>,
    /// One of the provider's assertion consumers.
    pub consumer: Url,
    /// How the response travels to `consumer`.
    pub binding: SamlBinding,
    pub relay_state: Option<String>,
    pub name_id: NameIdFormat,
    /// `ForceAuthn`: the user authenticates again even when signed in.
    pub force_authn: bool,
    /// `IsPassive`: the login fails where it would ask the user anything.
    pub is_passive: bool,
    /// The user the request's `Subject` names.
    pub login_hint: Option<String>,
    pub requested_context: Option<RequestedAuthnContext>,
}

/// The authentication contexts a request asks for (`RequestedAuthnContext`); requests asking
/// for none are refused when read.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequestedAuthnContext {
    pub comparison: AuthnContextComparison,
    /// `AuthnContextClassRef`s, in the order of preference.
    pub class_refs: Vec<AcrValue>,
}

/// How the context reached compares to the requested ones (SAML Core 3.3.2.2.1).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthnContextComparison {
    /// One of them.
    #[default]
    Exact,
    /// At least as strong as one of them.
    Minimum,
    /// No stronger than one of them.
    Maximum,
    /// Stronger than any of them.
    Better,
}
