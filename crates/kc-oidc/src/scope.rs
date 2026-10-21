use std::collections::BTreeSet;

use kc_model::vocabulary::scope::OPENID;
use kc_model::vocabulary::separator::SPACE_DELIMITED;
use kc_model::{Client, ClientScope, ClientScopeId, ScopeBinding};

use crate::error::{OAuthResult, Reason};

/// A parsed `scope` parameter.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ScopeRequest {
    names: BTreeSet<String>,
}

impl ScopeRequest {
    pub fn parse(scope: Option<&str>) -> Self {
        Self {
            names: scope
                .into_iter()
                .flat_map(str::split_ascii_whitespace)
                .map(str::to_owned)
                .collect(),
        }
    }

    pub fn openid(&self) -> bool {
        self.names.contains(OPENID)
    }

    fn scope_names(&self) -> impl Iterator<Item = &str> {
        self.names
            .iter()
            .map(String::as_str)
            .filter(|name| *name != OPENID)
    }
}

/// The client scopes a token is issued for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrantedScopes {
    openid: bool,
    scopes: Vec<ClientScope>,
}

impl GrantedScopes {
    /// The client's default scopes plus the requested optional ones. Requesting a scope the
    /// client does not have is an `invalid_scope` error.
    pub fn grant(
        client: &Client,
        realm_scopes: impl IntoIterator<Item = ClientScope>,
        request: &ScopeRequest,
    ) -> OAuthResult<Self> {
        let attached: Vec<(ClientScope, ScopeBinding)> = realm_scopes
            .into_iter()
            .filter_map(|scope| {
                client
                    .client_scopes
                    .get(&scope.id)
                    .map(|binding| (scope, *binding))
            })
            .collect();
        let unknown: Vec<String> = request
            .scope_names()
            .filter(|name| !attached.iter().any(|(scope, _)| scope.name == *name))
            .map(str::to_owned)
            .collect();
        if !unknown.is_empty() {
            return Err(Reason::UnknownScopes(unknown).into());
        }
        let scopes = attached
            .into_iter()
            .filter(|(scope, binding)| {
                *binding == ScopeBinding::Default
                    || request.scope_names().any(|name| scope.name == name)
            })
            .map(|(scope, _)| scope)
            .collect();
        Ok(Self {
            openid: request.openid(),
            scopes,
        })
    }

    /// Scopes stored with a session, as granted earlier.
    pub fn restore(
        openid: bool,
        ids: &BTreeSet<ClientScopeId>,
        realm_scopes: impl IntoIterator<Item = ClientScope>,
    ) -> Self {
        Self {
            openid,
            scopes: realm_scopes
                .into_iter()
                .filter(|scope| ids.contains(&scope.id))
                .collect(),
        }
    }

    /// Only the requested subset; requesting a scope outside the grant is `invalid_scope`
    /// (RFC 6749 section 6). An empty request keeps every scope.
    pub fn narrow(self, request: &ScopeRequest) -> OAuthResult<Self> {
        if request.names.is_empty() {
            return Ok(self);
        }
        let outside: Vec<String> = request
            .scope_names()
            .filter(|name| !self.scopes.iter().any(|scope| scope.name == *name))
            .chain((request.openid() && !self.openid).then_some(OPENID))
            .map(str::to_owned)
            .collect();
        if !outside.is_empty() {
            return Err(Reason::ScopesOutsideGrant(outside).into());
        }
        Ok(Self {
            openid: request.openid(),
            scopes: self
                .scopes
                .into_iter()
                .filter(|scope| request.scope_names().any(|name| scope.name == name))
                .collect(),
        })
    }

    pub fn openid(&self) -> bool {
        self.openid
    }

    pub fn scopes(&self) -> &[ClientScope] {
        &self.scopes
    }

    pub fn ids(&self) -> BTreeSet<ClientScopeId> {
        self.scopes.iter().map(|scope| scope.id).collect()
    }

    pub fn contains(&self, name: &str) -> bool {
        self.scopes.iter().any(|scope| scope.name == name)
    }

    /// The `scope` value of tokens and token responses.
    pub fn scope_claim(&self) -> String {
        self.openid
            .then_some(OPENID)
            .into_iter()
            .chain(
                self.scopes
                    .iter()
                    .filter(|scope| scope.include_in_token_scope)
                    .map(|scope| scope.name.as_str()),
            )
            .collect::<Vec<_>>()
            .join(SPACE_DELIMITED)
    }
}
