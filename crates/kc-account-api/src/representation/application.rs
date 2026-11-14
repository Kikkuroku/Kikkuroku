use std::collections::BTreeMap;

use kc_model::{
    Client, ClientIdentifier, ClientScope, ClientScopeId, ConsentScreen, ScopeName, Timestamp,
    UserConsent,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use url::Url;

/// An application the user signed in to, holds offline tokens of, or consented to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct ApplicationRepresentation {
    pub client_id: ClientIdentifier,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Where the application lives: its home URL, else its root URL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<Url>,
    /// Whether the application asks the user to consent to what it accesses.
    pub consent_required: bool,
    /// The application has a part in one of the user's online sessions.
    pub in_use: bool,
    /// The application holds offline tokens of the user.
    pub offline_access: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub consent: Option<ConsentRepresentation>,
}

/// What the user consented to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct ConsentRepresentation {
    pub granted_scopes: Vec<ConsentScopeRepresentation>,
    pub granted_at: Timestamp,
    pub updated_at: Timestamp,
}

/// The scopes a consent keeps: some of those it has.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ConsentUpdate {
    pub granted_scopes: Vec<ScopeReference>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ScopeReference {
    pub id: ClientScopeId,
}

/// A scope the user consented to, with the text the consent page showed for it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct ConsentScopeRepresentation {
    pub id: ClientScopeId,
    pub name: ScopeName,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_text: Option<String>,
}

/// How the user uses an application.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Usage {
    pub(crate) online: bool,
    pub(crate) offline: bool,
}

impl ApplicationRepresentation {
    /// `client` as the user uses it; consented scopes the realm no longer has are left out.
    pub(crate) fn of(
        client: &Client,
        usage: Usage,
        consent: Option<&UserConsent>,
        scopes: &BTreeMap<ClientScopeId, ClientScope>,
    ) -> Self {
        Self {
            client_id: client.client_id.clone(),
            name: client.name.clone(),
            description: client.description.clone(),
            url: client.home_url.clone().or_else(|| client.root_url.clone()),
            consent_required: client.consent_required,
            in_use: usage.online,
            offline_access: usage.offline,
            consent: consent.map(|consent| ConsentRepresentation {
                granted_scopes: consent
                    .scopes
                    .iter()
                    .filter_map(|id| scopes.get(id))
                    .map(ConsentScopeRepresentation::of)
                    .collect(),
                granted_at: consent.granted_at,
                updated_at: consent.updated_at,
            }),
        }
    }
}

impl ConsentScopeRepresentation {
    fn of(scope: &ClientScope) -> Self {
        Self {
            id: scope.id,
            name: scope.name.clone(),
            display_text: match &scope.consent_screen {
                ConsentScreen::ShownAs(text) => Some(text.clone()),
                ConsentScreen::Shown | ConsentScreen::Hidden => scope.description.clone(),
            },
        }
    }
}
