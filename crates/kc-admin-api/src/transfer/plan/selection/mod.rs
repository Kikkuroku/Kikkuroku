mod access;
mod built;
mod names;
mod others;
mod related;

use std::collections::BTreeMap;

use kc_model::authz::{AdminPermission, Policy};
use kc_model::validation::{FieldPath, Refusals, Validated};
use kc_model::{ClientScope, Locale, LocalizedTexts, RealmId, Role, StringMap};

use super::entities::{PlannedClient, PlannedGroup, PlannedUser};
use super::organizations::{PlannedOrganization, taken_domains};
use super::providers::PlannedProvider;
use super::select::{GroupInput, GroupScope, Selected, select_groups};
use super::written::Written;
use super::{Entry, ImportStrategy};
use crate::transfer::document::{
    ClientDocument, ClientScopeDocument, IdentityProviderDocument, OrganizationDocument,
    PermissionDocument, PolicyDocument, RealmDocument, RoleDocument, UserDocument,
};
use crate::transfer::snapshot::Snapshot;
use crate::vocabulary::document as member;

use self::access::{select_client_roles, select_realm_roles};
pub(super) use self::access::{select_clients, select_scopes};
pub(super) use self::others::select_identity_providers;
use self::others::{
    organization_id, select_organizations, select_permissions, select_policies, select_texts,
    select_users,
};

pub(super) type Chosen<'a, T> = Selected<(FieldPath, &'a T)>;

/// The document's entities the import writes, each with its field in the document.
pub(super) struct Selection<'a> {
    realm: RealmId,
    scopes: Chosen<'a, ClientScopeDocument>,
    roles: Chosen<'a, RoleDocument>,
    clients: Chosen<'a, ClientDocument>,
    /// The roles of each imported client, in the order of `clients`.
    client_roles: Vec<Chosen<'a, RoleDocument>>,
    groups: Selected<GroupInput<'a>>,
    users: Chosen<'a, UserDocument>,
    texts: Selected<(FieldPath, &'a Locale, &'a StringMap)>,
    identity_providers: Chosen<'a, IdentityProviderDocument>,
    organizations: Chosen<'a, OrganizationDocument>,
    /// The groups of each imported organization, in the order of `organizations`.
    organization_groups: Vec<Selected<GroupInput<'a>>>,
    /// Domains of imported organizations that other organizations have.
    taken_domains: Refusals,
    policies: Chosen<'a, PolicyDocument>,
    permissions: Chosen<'a, PermissionDocument>,
}

/// Every entity the import writes, built and checked.
pub(super) struct Built {
    pub(super) scopes: Vec<Written<ClientScope>>,
    pub(super) roles: Vec<Written<Role>>,
    pub(super) clients: Vec<PlannedClient>,
    pub(super) groups: Vec<PlannedGroup>,
    pub(super) users: Vec<PlannedUser>,
    pub(super) texts: Vec<Written<LocalizedTexts>>,
    pub(super) identity_providers: Vec<PlannedProvider>,
    pub(super) organizations: Vec<PlannedOrganization>,
    pub(super) policies: Vec<Written<Policy>>,
    pub(super) permissions: Vec<Written<AdminPermission>>,
}

impl<'a> Selection<'a> {
    /// The entities of `document` the import writes; fails on repeated keys and, with the
    /// `fail` strategy, on keys the realm holds.
    pub(super) fn of(
        document: &'a RealmDocument,
        snapshot: &Snapshot,
        strategy: ImportStrategy,
    ) -> Validated<Self> {
        let clients = select_clients(&document.clients, snapshot, strategy);
        let client_roles = clients
            .imported
            .iter()
            .map(|(field, client)| select_client_roles(field, client, snapshot, strategy))
            .collect();
        let organizations = select_organizations(&document.organizations, snapshot, strategy);
        let no_groups = BTreeMap::new();
        let organization_groups = organizations
            .imported
            .iter()
            .map(|(field, organization)| {
                let scope = GroupScope {
                    realm: snapshot.realm.id,
                    organization: Some((
                        &organization.alias,
                        organization_id(snapshot, &organization.alias),
                    )),
                    existing: snapshot
                        .organization_groups
                        .get(&organization.alias)
                        .unwrap_or(&no_groups),
                    strategy,
                };
                select_groups(
                    &organization.groups,
                    &field.at(member::GROUPS),
                    None,
                    &scope,
                )
            })
            .collect();
        let selection = Self {
            realm: snapshot.realm.id,
            scopes: select_scopes(&document.client_scopes, snapshot, strategy),
            roles: select_realm_roles(&document.roles, snapshot, strategy),
            clients,
            client_roles,
            groups: select_groups(
                &document.groups,
                &FieldPath::member(member::GROUPS),
                None,
                &GroupScope {
                    realm: snapshot.realm.id,
                    organization: None,
                    existing: &snapshot.groups,
                    strategy,
                },
            ),
            users: select_users(&document.users, snapshot, strategy),
            texts: select_texts(&document.localization, snapshot, strategy),
            identity_providers: select_identity_providers(
                &document.identity_providers,
                snapshot,
                strategy,
            ),
            taken_domains: taken_domains(&organizations.imported, snapshot),
            organizations,
            organization_groups,
            policies: select_policies(&document.policies, snapshot, strategy),
            permissions: select_permissions(&document.permissions, snapshot, strategy),
        };
        let errors = selection.errors();
        if errors.is_empty() {
            Ok(selection)
        } else {
            Err(errors)
        }
    }

    fn errors(&self) -> Refusals {
        self.scopes
            .errors
            .iter()
            .chain(&self.roles.errors)
            .chain(&self.clients.errors)
            .chain(
                self.client_roles
                    .iter()
                    .flat_map(|selected| &selected.errors),
            )
            .chain(&self.groups.errors)
            .chain(&self.users.errors)
            .chain(&self.texts.errors)
            .chain(&self.identity_providers.errors)
            .chain(&self.organizations.errors)
            .chain(
                self.organization_groups
                    .iter()
                    .flat_map(|selected| &selected.errors),
            )
            .chain(&self.taken_domains)
            .chain(&self.policies.errors)
            .chain(&self.permissions.errors)
            .cloned()
            .collect()
    }

    pub(super) fn skipped(&self) -> Vec<Entry> {
        self.scopes
            .skipped
            .iter()
            .chain(&self.roles.skipped)
            .chain(&self.clients.skipped)
            .chain(&self.groups.skipped)
            .chain(&self.users.skipped)
            .chain(&self.texts.skipped)
            .chain(&self.identity_providers.skipped)
            .chain(&self.organizations.skipped)
            .chain(
                self.organization_groups
                    .iter()
                    .flat_map(|selected| &selected.skipped),
            )
            .chain(&self.policies.skipped)
            .chain(&self.permissions.skipped)
            .cloned()
            .collect()
    }
}
