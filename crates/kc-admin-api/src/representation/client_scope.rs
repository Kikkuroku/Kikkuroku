use kc_model::{ClientScope, ClientScopeId, ConsentScreen, ScopeName};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::yes;

/// A client scope. Its protocol mappers and scope mappings are sub-resources and stay unchanged.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ClientScopeRepresentation {
    /// Read-only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<ClientScopeId>,
    pub name: ScopeName,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub consent: ConsentRepresentation,
    /// List the scope in the `scope` of issued tokens.
    #[serde(default = "yes")]
    pub include_in_token_scope: bool,
}

/// How the scope appears on the consent screen.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(
    tag = "display",
    rename_all = "snake_case",
    deny_unknown_fields,
    rename_all_fields = "camelCase"
)]
pub enum ConsentRepresentation {
    Hidden,
    /// Shown with `text`, or with the scope's name.
    Shown {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        text: Option<String>,
    },
}

impl Default for ConsentRepresentation {
    fn default() -> Self {
        Self::Shown { text: None }
    }
}

impl From<&ClientScope> for ClientScopeRepresentation {
    fn from(scope: &ClientScope) -> Self {
        Self {
            id: Some(scope.id),
            name: scope.name.clone(),
            description: scope.description.clone(),
            consent: match &scope.consent_screen {
                ConsentScreen::Hidden => ConsentRepresentation::Hidden,
                ConsentScreen::Shown => ConsentRepresentation::Shown { text: None },
                ConsentScreen::ShownAs(text) => ConsentRepresentation::Shown {
                    text: Some(text.clone()),
                },
            },
            include_in_token_scope: scope.include_in_token_scope,
        }
    }
}

impl ClientScopeRepresentation {
    pub fn apply(self, base: ClientScope) -> ClientScope {
        ClientScope {
            name: self.name,
            description: self.description,
            consent_screen: match self.consent {
                ConsentRepresentation::Hidden => ConsentScreen::Hidden,
                ConsentRepresentation::Shown { text: None } => ConsentScreen::Shown,
                ConsentRepresentation::Shown { text: Some(text) } => ConsentScreen::ShownAs(text),
            },
            include_in_token_scope: self.include_in_token_scope,
            ..base
        }
    }
}
