use std::collections::{BTreeMap, BTreeSet};

use kc_model::{Client, ClientScope, ClientScopeId, MapperName, Mapping, ScopeName};
use kc_oidc::Claims;
use kc_oidc::preview::{PreviewedMapper, PreviewedToken, TokenPreview};
use schemars::JsonSchema;
use serde::Serialize;
use serde_json::Value;

use super::{MappingRepresentation, ScopeBindingRepresentation};

/// The member naming a mapping's type.
const TYPE: &str = "type";

/// What a client would get for a user, computed as issued tokens are; nothing is issued,
/// signed or stored. Claims only an issued token has (`jti`, `sid`) are left out, and so is
/// what a login decides: `acr`, `amr` and session notes.
#[derive(Debug, Clone, PartialEq, Serialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct TokenPreviewRepresentation {
    /// The scope the tokens would carry.
    pub scope: String,
    /// The client's scopes, applied or not.
    pub client_scopes: Vec<TokenPreviewScopeRepresentation>,
    pub access_token: Claims,
    /// Empty when no ID token would be issued: without the scope `openid`, and for the
    /// client's service account.
    pub id_token: Claims,
    /// Empty without the scope `openid`, when userinfo refuses the access token.
    pub userinfo: Claims,
    /// What introspection would answer for the access token: everything, also when the client
    /// issues lightweight access tokens.
    pub introspection: Claims,
    /// The mappers that applied, in the order they run.
    pub mappers: Vec<TokenPreviewMapperRepresentation>,
}

/// A client scope of the client and whether it applies to the preview.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
pub struct TokenPreviewScopeRepresentation {
    pub id: ClientScopeId,
    pub name: ScopeName,
    #[serde(rename = "type")]
    pub binding: ScopeBindingRepresentation,
    pub applied: bool,
}

/// A protocol mapper that applied, and where its claims went.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct TokenPreviewMapperRepresentation {
    /// Unique within its client scope or the client.
    pub name: MapperName,
    /// The `type` of its mapping.
    #[serde(rename = "type")]
    pub kind: String,
    /// The name of the client scope it belongs to; null for the client's own mappers.
    pub client_scope: Option<ScopeName>,
    /// Where it applied; mappings of roles change the roles of every token.
    pub tokens: BTreeSet<PreviewedTokenRepresentation>,
    /// The top-level claims it wrote into any of `tokens`.
    pub claims: BTreeSet<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum PreviewedTokenRepresentation {
    Access,
    Id,
    Userinfo,
    Introspection,
}

impl From<PreviewedToken> for PreviewedTokenRepresentation {
    fn from(token: PreviewedToken) -> Self {
        match token {
            PreviewedToken::Access => Self::Access,
            PreviewedToken::Id => Self::Id,
            PreviewedToken::UserInfo => Self::Userinfo,
            PreviewedToken::Introspection => Self::Introspection,
        }
    }
}

impl TokenPreviewRepresentation {
    /// `preview` for `client`, whose scopes are among `realm_scopes`.
    #[must_use]
    pub fn of(preview: TokenPreview, client: &Client, realm_scopes: &[ClientScope]) -> Self {
        let applied = preview.scopes.ids();
        let names: BTreeMap<ClientScopeId, &ScopeName> = realm_scopes
            .iter()
            .map(|scope| (scope.id, &scope.name))
            .collect();
        Self {
            scope: preview.scopes.scope_claim(),
            client_scopes: realm_scopes
                .iter()
                .filter_map(|scope| {
                    let binding = client.client_scopes.get(&scope.id)?;
                    Some(TokenPreviewScopeRepresentation {
                        id: scope.id,
                        name: scope.name.clone(),
                        binding: (*binding).into(),
                        applied: applied.contains(&scope.id),
                    })
                })
                .collect(),
            access_token: preview.access_token,
            id_token: preview.id_token.unwrap_or_default(),
            userinfo: preview.userinfo.unwrap_or_default(),
            introspection: preview.introspection,
            mappers: preview
                .mappers
                .into_iter()
                .map(|mapper| TokenPreviewMapperRepresentation::of(mapper, &names))
                .collect(),
        }
    }
}

impl TokenPreviewMapperRepresentation {
    fn of(mapper: PreviewedMapper, scopes: &BTreeMap<ClientScopeId, &ScopeName>) -> Self {
        Self {
            kind: kind(&mapper.mapping),
            name: mapper.name,
            client_scope: mapper
                .scope
                .and_then(|id| scopes.get(&id))
                .map(|name| (*name).clone()),
            tokens: mapper.tokens.into_iter().map(Into::into).collect(),
            claims: mapper.claims,
        }
    }
}

/// The `type` the mapping has in the mapper's own representation.
fn kind(mapping: &Mapping) -> String {
    serde_json::to_value(MappingRepresentation::from(mapping))
        .ok()
        .and_then(|mapping| mapping.get(TYPE).and_then(Value::as_str).map(str::to_owned))
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mappers_are_named_by_the_type_of_their_mapping() {
        assert_eq!(kind(&Mapping::FullName), "full_name");
        assert_eq!(kind(&Mapping::AudienceResolve), "audience_resolve");
    }
}
