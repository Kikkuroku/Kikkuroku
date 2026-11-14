use std::collections::BTreeMap;

use kc_model::{Alias, GroupId, IdentityProviderId, OrganizationId};

use super::super::leftovers::Leftovers;
use crate::transfer::snapshot::{GroupPath, Snapshot};

use super::Selection;
use super::others::{identity_provider_id, organization_id};

impl Selection<'_> {
    /// The realm's organizations and the imported ones, by alias.
    pub(super) fn organization_names(
        &self,
        snapshot: &Snapshot,
    ) -> BTreeMap<Alias, OrganizationId> {
        snapshot
            .organizations
            .iter()
            .map(|(alias, organization)| (alias.clone(), organization.id))
            .chain(self.organizations.imported.iter().map(|(_, organization)| {
                let alias = &organization.alias;
                (alias.clone(), organization_id(snapshot, alias))
            }))
            .collect()
    }

    /// The realm's identity providers that stay and the imported ones, by alias.
    pub(super) fn identity_provider_names(
        &self,
        snapshot: &Snapshot,
        leftovers: &Leftovers,
    ) -> BTreeMap<Alias, IdentityProviderId> {
        snapshot
            .identity_providers
            .iter()
            .filter(|(alias, _)| leftovers.keeps_identity_provider(alias))
            .map(|(alias, provider)| (alias.clone(), provider.id))
            .chain(
                self.identity_providers
                    .imported
                    .iter()
                    .map(|(_, provider)| {
                        let alias = &provider.alias;
                        (alias.clone(), identity_provider_id(snapshot, alias))
                    }),
            )
            .collect()
    }

    /// The groups of the organizations the realm holds and of the imported ones, by
    /// organization alias and path.
    pub(super) fn organization_group_names(
        &self,
        snapshot: &Snapshot,
    ) -> BTreeMap<Alias, BTreeMap<GroupPath, GroupId>> {
        let held = snapshot.organization_groups.iter().map(|(alias, groups)| {
            let ids = groups.iter().map(|(path, group)| (path.clone(), group.id));
            (alias.clone(), ids.collect::<BTreeMap<_, _>>())
        });
        let imported = self
            .organizations
            .imported
            .iter()
            .zip(&self.organization_groups)
            .map(|((_, organization), groups)| {
                let ids = groups
                    .imported
                    .iter()
                    .map(|input| (input.path.clone(), input.id));
                (organization.alias.clone(), ids.collect::<BTreeMap<_, _>>())
            });
        held.chain(imported).fold(
            BTreeMap::new(),
            |all: BTreeMap<Alias, BTreeMap<GroupPath, GroupId>>, (alias, groups)| {
                let merged = all
                    .get(&alias)
                    .cloned()
                    .unwrap_or_default()
                    .into_iter()
                    .chain(groups)
                    .collect();
                all.into_iter().chain([(alias, merged)]).collect()
            },
        )
    }
}
