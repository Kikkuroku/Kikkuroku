use std::collections::BTreeSet;

use kc_model::vocabulary::scope::OPENID;
use kc_model::vocabulary::separator::SPACE_DELIMITED;
use kc_model::{Client, ClientScope, ClientScopeId, ScopeBinding, ScopeParameter};

use crate::error::{OAuthResult, Reason};
use crate::vocabulary::scope_argument;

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

    /// The arguments `scope` was requested with as `name:argument`; none when it takes no
    /// argument.
    pub fn arguments<'a>(&'a self, scope: &'a ClientScope) -> impl Iterator<Item = &'a str> {
        self.scope_names()
            .filter(|_| scope.parameter != ScopeParameter::None)
            .filter_map(|name| name.split_once(scope_argument::SEPARATOR))
            .filter(|(base, _)| scope.name == *base)
            .map(|(_, argument)| argument)
    }

    /// Whether `name`, a requested scope, asks for `scope`: by its name, or with an argument.
    fn asks_for(name: &str, scope: &ClientScope) -> bool {
        scope.name == name
            || scope.parameter != ScopeParameter::None
                && name
                    .split_once(scope_argument::SEPARATOR)
                    .is_some_and(|(base, _)| scope.name == base)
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
            .filter(|name| {
                !attached
                    .iter()
                    .any(|(scope, _)| ScopeRequest::asks_for(name, scope))
            })
            .map(str::to_owned)
            .collect();
        if !unknown.is_empty() {
            return Err(Reason::UnknownScopes(unknown).into());
        }
        let scopes = attached
            .into_iter()
            .filter(|(scope, binding)| {
                *binding == ScopeBinding::Default
                    || request
                        .scope_names()
                        .any(|name| ScopeRequest::asks_for(name, scope))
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
            .filter(|name| {
                !self
                    .scopes
                    .iter()
                    .any(|scope| ScopeRequest::asks_for(name, scope))
            })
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
                .filter(|scope| {
                    request
                        .scope_names()
                        .any(|name| ScopeRequest::asks_for(name, scope))
                })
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

#[cfg(test)]
mod tests {
    use kc_model::{RealmId, TenantContext, TenantId};

    use super::*;

    fn realm_scopes() -> Vec<ClientScope> {
        let realm = TenantContext::new(TenantId::generate()).realm(RealmId::generate());
        let scope =
            |name: &str| ClientScope::new(ClientScopeId::generate(), realm, name.parse().unwrap());
        vec![
            scope("profile"),
            scope("organization").with_parameter(ScopeParameter::Organization),
        ]
    }

    fn client(scopes: &[ClientScope]) -> Client {
        let realm = TenantContext::new(TenantId::generate()).realm(RealmId::generate());
        scopes.iter().fold(
            Client::new(
                kc_model::ClientId::generate(),
                realm,
                "app".parse().unwrap(),
            ),
            |client, scope| client.with_scope(scope.id, ScopeBinding::Optional),
        )
    }

    #[test]
    fn only_scopes_with_a_parameter_take_arguments() {
        let scopes = realm_scopes();
        let client = client(&scopes);
        let request = ScopeRequest::parse(Some("openid organization:acme organization:globex"));
        let granted = GrantedScopes::grant(&client, scopes.clone(), &request).unwrap();
        assert!(granted.contains("organization"));
        assert!(!granted.contains("profile"));
        let arguments: Vec<&str> = request.arguments(&scopes[1]).collect();
        assert_eq!(arguments, ["acme", "globex"]);
        assert_eq!(request.arguments(&scopes[0]).count(), 0);
        assert_eq!(granted.scope_claim(), "openid organization");

        let refused = GrantedScopes::grant(
            &client,
            scopes.clone(),
            &ScopeRequest::parse(Some("profile:x")),
        );
        assert!(refused.is_err());
        let narrowed = granted.narrow(&ScopeRequest::parse(Some("organization:acme")));
        assert!(narrowed.is_ok_and(|narrowed| narrowed.contains("organization")));
    }
}
