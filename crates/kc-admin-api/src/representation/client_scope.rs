use kc_model::{ClientScope, ClientScopeId, ConsentScreen, ScopeName, ScopeParameter};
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
    /// What an argument names when the scope is requested as `name:argument`.
    #[serde(default)]
    pub parameter: ScopeParameterRepresentation,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ScopeParameterRepresentation {
    /// The scope takes no argument.
    #[default]
    None,
    /// An organization by alias, or `*` for every organization of the user.
    Organization,
    /// A user, by username, who may act for the signed-in user through token exchange.
    UserDelegation,
    /// A client, by client id, whose service account may act for the signed-in user.
    ClientDelegation,
}

impl From<ScopeParameter> for ScopeParameterRepresentation {
    fn from(parameter: ScopeParameter) -> Self {
        match parameter {
            ScopeParameter::None => Self::None,
            ScopeParameter::Organization => Self::Organization,
            ScopeParameter::UserDelegation => Self::UserDelegation,
            ScopeParameter::ClientDelegation => Self::ClientDelegation,
        }
    }
}

impl From<ScopeParameterRepresentation> for ScopeParameter {
    fn from(parameter: ScopeParameterRepresentation) -> Self {
        match parameter {
            ScopeParameterRepresentation::None => Self::None,
            ScopeParameterRepresentation::Organization => Self::Organization,
            ScopeParameterRepresentation::UserDelegation => Self::UserDelegation,
            ScopeParameterRepresentation::ClientDelegation => Self::ClientDelegation,
        }
    }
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
            parameter: scope.parameter.into(),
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
            parameter: self.parameter.into(),
            ..base
        }
    }
}
