use std::collections::BTreeMap;

use kc_model::validation::FieldPath;
use kc_model::{
    Alias, IdentityProviderId, Locale, OrganizationId, PermissionName, PolicyName, StringMap,
    Username,
};

use super::super::select::{Judge, Selected, select, select_entries};
use super::super::{Entry, ImportStrategy, ids};
use crate::transfer::document::{
    IdentityProviderDocument, OrganizationDocument, PermissionDocument, PolicyDocument,
    UserDocument,
};
use crate::transfer::snapshot::Snapshot;
use crate::vocabulary::document as member;

use super::Chosen;

/// Users the realm holds are never overwritten: with `overwrite` they are skipped.
pub(super) fn select_users<'a>(
    users: &'a [UserDocument],
    snapshot: &Snapshot,
    strategy: ImportStrategy,
) -> Chosen<'a, UserDocument> {
    let exists = |username: &Username| snapshot.users.contains_key(username);
    let entry = |username: &Username| Entry::User {
        username: username.clone(),
    };
    let judge = Judge {
        exists: &exists,
        entry: &entry,
        strategy: match strategy {
            ImportStrategy::Overwrite => ImportStrategy::Skip,
            kept => kept,
        },
    };
    select(
        users,
        &FieldPath::member(member::USERS),
        member::USERNAME,
        |user| user.username.clone(),
        &judge,
    )
}

pub(super) fn select_policies<'a>(
    policies: &'a [PolicyDocument],
    snapshot: &Snapshot,
    strategy: ImportStrategy,
) -> Chosen<'a, PolicyDocument> {
    let exists = |name: &PolicyName| snapshot.policies.contains_key(name);
    let entry = |name: &PolicyName| Entry::Policy { name: name.clone() };
    let judge = Judge {
        exists: &exists,
        entry: &entry,
        strategy,
    };
    select(
        policies,
        &FieldPath::member(member::POLICIES),
        member::NAME,
        |policy| policy.name.clone(),
        &judge,
    )
}

pub(super) fn select_permissions<'a>(
    permissions: &'a [PermissionDocument],
    snapshot: &Snapshot,
    strategy: ImportStrategy,
) -> Chosen<'a, PermissionDocument> {
    let exists = |name: &PermissionName| snapshot.permissions.contains_key(name);
    let entry = |name: &PermissionName| Entry::Permission { name: name.clone() };
    let judge = Judge {
        exists: &exists,
        entry: &entry,
        strategy,
    };
    select(
        permissions,
        &FieldPath::member(member::PERMISSIONS),
        member::NAME,
        |permission| permission.name.clone(),
        &judge,
    )
}

pub(super) fn select_texts<'a>(
    localization: &'a BTreeMap<Locale, StringMap>,
    snapshot: &Snapshot,
    strategy: ImportStrategy,
) -> Selected<(FieldPath, &'a Locale, &'a StringMap)> {
    let exists = |locale: &Locale| snapshot.localization.contains_key(locale);
    let entry = |locale: &Locale| Entry::Localization {
        locale: locale.clone(),
    };
    let judge = Judge {
        exists: &exists,
        entry: &entry,
        strategy,
    };
    select_entries(
        localization,
        &FieldPath::member(member::LOCALIZATION),
        &judge,
    )
}

pub(in crate::transfer::plan) fn select_identity_providers<'a>(
    providers: &'a [IdentityProviderDocument],
    snapshot: &Snapshot,
    strategy: ImportStrategy,
) -> Chosen<'a, IdentityProviderDocument> {
    let exists = |alias: &Alias| snapshot.identity_providers.contains_key(alias);
    let entry = |alias: &Alias| Entry::IdentityProvider {
        alias: alias.clone(),
    };
    let judge = Judge {
        exists: &exists,
        entry: &entry,
        strategy,
    };
    select(
        providers,
        &FieldPath::member(member::IDENTITY_PROVIDERS),
        member::ALIAS,
        |provider| provider.alias.clone(),
        &judge,
    )
}

pub(super) fn select_organizations<'a>(
    organizations: &'a [OrganizationDocument],
    snapshot: &Snapshot,
    strategy: ImportStrategy,
) -> Chosen<'a, OrganizationDocument> {
    let exists = |alias: &Alias| snapshot.organizations.contains_key(alias);
    let entry = |alias: &Alias| Entry::Organization {
        alias: alias.clone(),
    };
    let judge = Judge {
        exists: &exists,
        entry: &entry,
        strategy,
    };
    select(
        organizations,
        &FieldPath::member(member::ORGANIZATIONS),
        member::ALIAS,
        |organization| organization.alias.clone(),
        &judge,
    )
}

/// The id the organization `alias` has, or gets from the import.
pub(super) fn organization_id(snapshot: &Snapshot, alias: &Alias) -> OrganizationId {
    snapshot.organizations.get(alias).map_or_else(
        || ids::organization(snapshot.realm.id, alias),
        |held| held.id,
    )
}

/// The id the identity provider `alias` has, or gets from the import.
pub(super) fn identity_provider_id(snapshot: &Snapshot, alias: &Alias) -> IdentityProviderId {
    snapshot.identity_providers.get(alias).map_or_else(
        || ids::identity_provider(snapshot.realm.id, alias),
        |held| held.id,
    )
}
