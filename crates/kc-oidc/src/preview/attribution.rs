use std::collections::{BTreeMap, BTreeSet};

use kc_model::vocabulary::claim;
use kc_model::{Client, ClientScopeId, MapperName, Mapping, ProtocolMapper};

use crate::scope::GrantedScopes;
use crate::token::RESERVED_CLAIMS;

/// A token or answer mappers contribute to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum PreviewedToken {
    Access,
    Id,
    UserInfo,
    Introspection,
}

impl PreviewedToken {
    /// Whether what a mapper writes into the claim `name` reaches the token.
    fn keeps(self, name: &str) -> bool {
        match (self, name) {
            (Self::Access, claim::AUDIENCE) => true,
            (Self::Id | Self::UserInfo | Self::Introspection, claim::SUBJECT) => false,
            _ => !RESERVED_CLAIMS.contains(&name),
        }
    }
}

/// A mapper that applied to the preview.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreviewedMapper {
    pub name: MapperName,
    /// The scope it belongs to; `None` for the client's own.
    pub scope: Option<ClientScopeId>,
    pub mapping: Mapping,
    /// Where it ran; mappings of roles change the roles of every token.
    pub tokens: BTreeSet<PreviewedToken>,
    /// The top-level claims it wrote into any of them.
    pub claims: BTreeSet<String>,
}

/// A mapper and where it comes from.
pub(super) struct Source {
    scope: Option<ClientScopeId>,
    name: MapperName,
    pub(super) mapper: ProtocolMapper,
}

type Key = (Option<ClientScopeId>, MapperName);

impl Source {
    /// Mappers of the granted scopes, then the client's own, in the order they run.
    pub(super) fn all(client: &Client, scopes: &GrantedScopes) -> Vec<Self> {
        scopes
            .scopes()
            .iter()
            .flat_map(|scope| {
                scope
                    .protocol_mappers
                    .iter()
                    .map(|mapper| (Some(scope.id), mapper))
            })
            .chain(client.protocol_mappers.iter().map(|mapper| (None, mapper)))
            .map(|(scope, (name, mapper))| Self {
                scope,
                name: name.clone(),
                mapper: mapper.clone(),
            })
            .collect()
    }

    fn key(&self) -> Key {
        (self.scope, self.name.clone())
    }
}

/// The claims each mapper that ran for one token wrote.
pub(super) struct Trace(BTreeMap<Key, BTreeSet<String>>);

impl Trace {
    /// `written` are the claims of `sources`, in their order.
    pub(super) fn of(sources: &[Source], written: Vec<Option<BTreeSet<String>>>) -> Self {
        Self(
            sources
                .iter()
                .zip(written)
                .filter_map(|(source, written)| written.map(|claims| (source.key(), claims)))
                .collect(),
        )
    }
}

/// What each of `sources` wrote into the tokens of `traces`; those without a trace are not
/// issued. Mappers of SAML assertions are left out.
pub(super) fn attributed(
    sources: &[Source],
    traces: &[(PreviewedToken, Option<&Trace>)],
) -> Vec<PreviewedMapper> {
    sources
        .iter()
        .filter(|source| !matches!(source.mapper.mapping, Mapping::SamlAttribute(_)))
        .map(|source| {
            let key = source.key();
            let maps_roles = matches!(
                source.mapper.mapping,
                Mapping::HardcodedRole(_) | Mapping::RoleRename(_)
            );
            let issued = traces
                .iter()
                .filter_map(|(token, trace)| trace.map(|trace| (*token, trace)));
            let ran = issued
                .clone()
                .filter(|(_, trace)| maps_roles || trace.0.contains_key(&key))
                .map(|(token, _)| token)
                .collect();
            let claims = issued
                .flat_map(|(token, trace)| {
                    trace
                        .0
                        .get(&key)
                        .into_iter()
                        .flatten()
                        .filter(move |name| token.keeps(name))
                })
                .cloned()
                .collect();
            PreviewedMapper {
                name: source.name.clone(),
                scope: source.scope,
                mapping: source.mapper.mapping.clone(),
                tokens: ran,
                claims,
            }
        })
        .collect()
}
