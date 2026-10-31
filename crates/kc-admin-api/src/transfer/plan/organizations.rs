//! A document's organizations with their groups, built against the realm with identity providers
//! resolved by alias.

use std::collections::BTreeSet;

use kc_model::validation::{FieldPath, Refusals, Refused, Validated, all, both, validated, within};
use kc_model::{DomainName, Invalid, Organization, OrganizationId};

use super::Step;
use super::entities::{Context, PlannedGroup};
use super::steps::group_steps;
use super::written::{Outcome, Written};
use crate::representation::{DomainRepresentation, OrganizationRepresentation};
use crate::transfer::document::OrganizationDocument;
use crate::transfer::snapshot::Snapshot;
use crate::violation::Refusal;
use crate::vocabulary::document as member;

/// An organization the import writes, with its groups.
pub(super) struct PlannedOrganization {
    pub(super) organization: Written<Organization>,
    pub(super) groups: Vec<PlannedGroup>,
}

impl PlannedOrganization {
    pub(super) fn outcome(&self) -> Outcome {
        self.organization.outcome()
    }

    /// The organization, then its groups, parents first.
    pub(super) fn steps(&self) -> impl Iterator<Item = Step> + '_ {
        let organization = self
            .organization
            .creation()
            .map(|organization| Step::CreateOrganization(Box::new(organization)))
            .into_iter()
            .chain(
                self.organization
                    .update()
                    .map(|organization| Step::UpdateOrganization(Box::new(organization))),
            );
        organization.chain(
            self.groups
                .iter()
                .flat_map(|planned| group_steps(&planned.group)),
        )
    }
}

impl Context<'_> {
    /// The organization `document` describes, replacing the realm's of the same alias. New
    /// organizations need the realm to have organizations on.
    pub(super) fn organization(
        &self,
        field: &FieldPath,
        document: &OrganizationDocument,
    ) -> Validated<Written<Organization>> {
        let current = self.snapshot.organizations.get(&document.alias).cloned();
        let disabled: Refusals = (current.is_none() && !self.organizations_enabled)
            .then(|| Refused::new(field, Refusal::OrganizationsDisabled))
            .into_iter()
            .collect();
        let providers_at = field.at(member::IDENTITY_PROVIDERS);
        let providers = all(document.identity_providers.iter().map(|(alias, link)| {
            self.names
                .identity_provider_id(alias, &providers_at.at(alias.as_str()))
                .map(|id| (id, *link))
        }));
        let domains_at = field.at(member::DOMAINS);
        let domains = all(document.domains.iter().map(|(name, domain)| {
            let at = domains_at.at(name.as_str()).at(member::IDENTITY_PROVIDER);
            domain
                .identity_provider
                .as_ref()
                .map(|alias| self.names.identity_provider_id(alias, &at))
                .transpose()
                .map(|provider| {
                    let settings = DomainRepresentation {
                        verified: domain.verified,
                        identity_provider: provider,
                        auto_redirect: domain.auto_redirect,
                    };
                    (name.clone(), settings)
                })
        }));
        let ((providers, domains), ()) = both(both(providers, domains), validated((), disabled))?;
        let base = current.clone().unwrap_or_else(|| {
            Organization::new(
                self.names
                    .organizations
                    .get(&document.alias)
                    .copied()
                    .unwrap_or_else(OrganizationId::generate),
                self.snapshot.realm.context(),
                document.name.clone(),
                document.alias.clone(),
            )
        });
        let organization = OrganizationRepresentation {
            id: None,
            name: document.name.clone(),
            alias: document.alias.clone(),
            enabled: document.enabled,
            description: document.description.clone(),
            redirect_url: document.redirect_url.clone(),
            attributes: document.attributes.clone(),
            domains: domains.into_iter().collect(),
            identity_providers: providers.into_iter().collect(),
        }
        .apply(base)
        .map_err(|errors| within(field, errors))?;
        Ok(Written::whole(organization, current))
    }
}

/// Errors on the domains of `imported` that another organization has once the import is done:
/// one the realm keeps, or one earlier in the document.
pub(super) fn taken_domains(
    imported: &[(FieldPath, &OrganizationDocument)],
    snapshot: &Snapshot,
) -> Refusals {
    let replaced: BTreeSet<_> = imported
        .iter()
        .map(|(_, organization)| &organization.alias)
        .collect();
    let kept: BTreeSet<&DomainName> = snapshot
        .organizations
        .values()
        .filter(|organization| !replaced.contains(&organization.alias))
        .flat_map(|organization| organization.domains.keys())
        .collect();
    imported
        .iter()
        .enumerate()
        .flat_map(|(index, (field, organization))| {
            let earlier: BTreeSet<&DomainName> = imported
                .iter()
                .take(index)
                .flat_map(|(_, other)| other.domains.keys())
                .collect();
            let kept = &kept;
            organization
                .domains
                .keys()
                .filter(move |domain| kept.contains(domain) || earlier.contains(domain))
                .map(move |domain| {
                    Refused::new(
                        field.at(member::DOMAINS).at(domain.as_str()),
                        Invalid::Exists,
                    )
                })
        })
        .collect()
}
