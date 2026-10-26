//! A document's identity providers with their mappers, built against the realm with flows and
//! roles resolved by natural key.

use std::collections::BTreeMap;

use kc_model::validation::{FieldPath, Refused, Validated, all, both, validated, within};
use kc_model::{
    Alias, AuthenticationFlowId, EntityKind, IdentityProvider, IdentityProviderId,
    IdentityProviderMapper, IdentityProviderMapperId, Invalid, MapperName,
};

use super::entities::Context;
use super::written::{Outcome, Written};
use super::{Step, ids};
use crate::representation::{IdentityProviderMapperRepresentation, IdentityProviderRepresentation};
use crate::transfer::document::{IdentityProviderDocument, IdpMapperDocument};
use crate::vocabulary::document as member;

/// An identity provider the import writes, with its mappers.
pub(super) struct PlannedProvider {
    pub(super) provider: Written<IdentityProvider>,
    pub(super) mappers: Vec<Written<IdentityProviderMapper>>,
    /// The mappers of the realm's provider the document leaves out.
    pub(super) dropped: Vec<IdentityProviderMapperId>,
}

impl PlannedProvider {
    /// The provider's outcome; changing only its mappers updates it too.
    pub(super) fn outcome(&self) -> Outcome {
        let mappers_change = !self.dropped.is_empty()
            || self
                .mappers
                .iter()
                .any(|mapper| mapper.outcome() != Outcome::Unchanged);
        match self.provider.outcome() {
            Outcome::Unchanged if mappers_change => Outcome::Updated,
            outcome => outcome,
        }
    }

    /// The provider, then the mappers it loses, then those it gains or changes.
    pub(super) fn steps(&self) -> impl Iterator<Item = Step> + '_ {
        let provider = self
            .provider
            .creation()
            .map(|provider| Step::CreateIdentityProvider(Box::new(provider)))
            .into_iter()
            .chain(
                self.provider
                    .update()
                    .map(|provider| Step::UpdateIdentityProvider(Box::new(provider))),
            );
        let mappers = self.mappers.iter().flat_map(|mapper| {
            mapper
                .creation()
                .map(Step::CreateIdpMapper)
                .into_iter()
                .chain(mapper.update().map(Step::UpdateIdpMapper))
        });
        provider
            .chain(self.dropped.iter().copied().map(Step::DeleteIdpMapper))
            .chain(mappers)
    }
}

/// The provider a mapper of the document belongs to.
struct Owner<'a> {
    id: IdentityProviderId,
    alias: &'a Alias,
    held: Option<&'a BTreeMap<MapperName, IdentityProviderMapper>>,
}

impl Context<'_> {
    /// The provider `document` describes, replacing the realm's of the same alias, with its
    /// mappers converged to the document's.
    pub(super) fn identity_provider(
        &self,
        field: &FieldPath,
        document: &IdentityProviderDocument,
    ) -> Validated<PlannedProvider> {
        let current = self
            .snapshot
            .identity_providers
            .get(&document.alias)
            .cloned();
        let id = current.as_ref().map_or_else(
            || ids::identity_provider(self.snapshot.realm.id, &document.alias),
            |held| held.id,
        );
        let flows = both(
            self.flow(
                document.first_broker_login_flow.as_ref(),
                field.at(member::FIRST_BROKER_LOGIN_FLOW),
            ),
            self.flow(
                document.post_broker_login_flow.as_ref(),
                field.at(member::POST_BROKER_LOGIN_FLOW),
            ),
        );
        let provider = flows.and_then(|(first, post)| {
            let representation = IdentityProviderRepresentation {
                id: None,
                alias: document.alias.clone(),
                display_name: document.display_name.clone(),
                enabled: document.enabled,
                trust_email: document.trust_email,
                store_token: document.store_token,
                visibility: document.visibility,
                sync_mode: document.sync_mode,
                admin_roles: document.admin_roles,
                first_broker_login_flow: first,
                post_broker_login_flow: post,
                config: document.config.clone().map_authentication(Into::into),
            };
            match &current {
                Some(held) => representation.apply(held.clone(), self.presets),
                None => representation.create(id, self.snapshot.realm.context(), self.presets),
            }
            .map_err(|errors| within(field, errors))
        });
        let owner = Owner {
            id,
            alias: &document.alias,
            held: self.snapshot.idp_mappers.get(&document.alias),
        };
        let at = field.at(member::MAPPERS);
        let mappers = all(document
            .mappers
            .iter()
            .map(|(name, mapper)| self.idp_mapper(&at.at(name.as_str()), &owner, name, mapper)));
        let (provider, mappers) = both(provider, mappers)?;
        let dropped = owner
            .held
            .into_iter()
            .flatten()
            .filter(|(name, _)| !document.mappers.contains_key(*name))
            .map(|(_, mapper)| mapper.id)
            .collect();
        Ok(PlannedProvider {
            provider: Written::whole(provider, current),
            mappers,
            dropped,
        })
    }

    fn idp_mapper(
        &self,
        field: &FieldPath,
        owner: &Owner<'_>,
        name: &MapperName,
        document: &IdpMapperDocument,
    ) -> Validated<Written<IdentityProviderMapper>> {
        let current = owner.held.and_then(|held| held.get(name)).cloned();
        let role_at = field.at(member::MAPPING).at(member::ROLE);
        let group_at = field.at(member::MAPPING).at(member::GROUP);
        let mapping = document.mapping.clone().resolve(
            |role| self.names.role(role, &role_at).map_err(|error| vec![error]),
            |group| self.names.group_at(&group, &group_at),
        )?;
        validated((), mapping.refusals(&field.at(member::MAPPING)))?;
        let base = current.clone().unwrap_or_else(|| {
            IdentityProviderMapper::new(
                ids::identity_provider_mapper(owner.id, name),
                self.snapshot.realm.context(),
                owner.alias.clone(),
                name.clone(),
                mapping.clone().into(),
            )
        });
        let mapper = IdentityProviderMapperRepresentation {
            id: None,
            name: name.clone(),
            mapping,
            sync_mode: document.sync_mode,
        }
        .apply(base);
        Ok(Written::whole(mapper, current))
    }

    /// The realm's flow `alias` names, if any; flows are not part of documents.
    fn flow(
        &self,
        alias: Option<&Alias>,
        field: FieldPath,
    ) -> Validated<Option<AuthenticationFlowId>> {
        alias
            .map(|alias| {
                self.snapshot.flows.get(alias).copied().ok_or_else(|| {
                    vec![
                        Refused::new(
                            field,
                            Invalid::Unknown {
                                kind: EntityKind::AuthenticationFlow,
                            },
                        )
                        .with_parameters([alias.to_string()]),
                    ]
                })
            })
            .transpose()
    }
}
