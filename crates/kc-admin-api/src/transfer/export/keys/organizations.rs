use std::collections::BTreeMap;

use kc_model::{Group, GroupId, IdentityProviderId, Organization};

use crate::transfer::document::{GroupDocument, OrganizationDocument, OrganizationDomainDocument};
use crate::transfer::export::DanglingReference;
use crate::transfer::snapshot::{display_path, group_paths};
use crate::vocabulary::{document as member, separator};

use super::Keys;

/// The groups of `organization` among `groups`.
pub(super) fn groups_of(groups: &[Group], organization: &Organization) -> Vec<Group> {
    groups
        .iter()
        .filter(|group| group.organization_id == Some(organization.id))
        .cloned()
        .collect()
}

/// `/a/b` of every group whose ancestors are all among `groups`.
pub(super) fn paths(groups: &[Group]) -> BTreeMap<GroupId, String> {
    group_paths(groups.to_vec())
        .into_iter()
        .map(|(path, group)| (group.id, display_path(&path)))
        .collect()
}

impl Keys {
    /// `organization` with `groups`, the realm's organization groups; identity providers by
    /// alias.
    pub(in crate::transfer::export) fn organization(
        &self,
        organization: &Organization,
        groups: &[Group],
    ) -> Result<OrganizationDocument, DanglingReference> {
        let at = [member::ORGANIZATIONS, organization.alias.as_str()].join(separator::PATH);
        let provider = |id: &IdentityProviderId, path: &[&str]| {
            self.identity_providers
                .get(id)
                .cloned()
                .ok_or_else(|| DanglingReference {
                    at: [at.as_str()]
                        .into_iter()
                        .chain(path.iter().copied())
                        .collect::<Vec<_>>()
                        .join(separator::PATH),
                })
        };
        let identity_providers = organization
            .identity_providers
            .iter()
            .map(|(id, link)| {
                provider(id, &[member::IDENTITY_PROVIDERS]).map(|alias| (alias, link.into()))
            })
            .collect::<Result<_, _>>()?;
        let domains = organization
            .domains
            .iter()
            .map(|(name, domain)| {
                domain
                    .identity_provider
                    .map(|id| provider(&id, &[member::DOMAINS, name.as_str()]))
                    .transpose()
                    .map(|identity_provider| {
                        let document = OrganizationDomainDocument {
                            verified: domain.verified,
                            identity_provider,
                            auto_redirect: domain.auto_redirect,
                        };
                        (name.clone(), document)
                    })
            })
            .collect::<Result<_, _>>()?;
        Ok(OrganizationDocument {
            alias: organization.alias.clone(),
            name: organization.name.clone(),
            enabled: organization.enabled,
            description: organization.description.clone(),
            redirect_url: organization.redirect_url.clone(),
            attributes: organization.attributes.clone(),
            domains,
            identity_providers,
            groups: self.groups(&groups_of(groups, organization), None),
        })
    }

    /// The tree of the groups below `parent`, by name.
    pub(in crate::transfer::export) fn groups(
        &self,
        groups: &[Group],
        parent: Option<GroupId>,
    ) -> Vec<GroupDocument> {
        let children: BTreeMap<_, &Group> = groups
            .iter()
            .filter(|group| group.parent_id == parent)
            .map(|group| (group.name.clone(), group))
            .collect();
        children
            .into_values()
            .map(|group| GroupDocument {
                name: group.name.clone(),
                description: group.description.clone(),
                attributes: group.attributes.clone(),
                roles: self.role_refs(&group.role_mappings),
                sub_groups: self.groups(groups, Some(group.id)),
            })
            .collect()
    }
}
