use std::collections::{BTreeMap, BTreeSet};

use kc_model::validation::{FieldPath, Refused, Validated, all};
use kc_model::vocabulary::separator::GROUP_PATH;
use kc_model::{
    Alias, ClientId, ClientIdentifier, ClientScopeId, EntityKind, GroupId, GroupName,
    IdentityProviderId, Invalid, MapperName, OrganizationId, PolicyId, PolicyName, ProtocolMappers,
    RoleId, ScopeName, UserId, Username,
};

use crate::transfer::document::{MapperDocument, RoleRef, RoleRefs};
use crate::transfer::snapshot::{GroupPath, RoleKey};
use crate::vocabulary::field as admin_field;

const fn unknown(kind: EntityKind) -> Invalid {
    Invalid::Unknown { kind }
}

/// Every entity a document can refer to once the import is done: the realm's and the new
/// ones, by natural key.
#[derive(Debug, Clone)]
pub(super) struct Names {
    pub(super) scopes: BTreeMap<ScopeName, ClientScopeId>,
    pub(super) clients: BTreeMap<ClientIdentifier, ClientId>,
    pub(super) roles: BTreeMap<RoleKey, RoleId>,
    pub(super) groups: BTreeMap<GroupPath, GroupId>,
    pub(super) users: BTreeMap<Username, UserId>,
    pub(super) organizations: BTreeMap<Alias, OrganizationId>,
    /// The groups of the organizations a document names, by organization alias and path.
    pub(super) organization_groups: BTreeMap<Alias, BTreeMap<GroupPath, GroupId>>,
    pub(super) policies: BTreeMap<PolicyName, PolicyId>,
    pub(super) identity_providers: BTreeMap<Alias, IdentityProviderId>,
}

/// The ids `keys` name in `names`, or an error on `field` for every unknown one.
fn resolved<K: Ord + ToString, I: Copy + Ord>(
    names: &BTreeMap<K, I>,
    keys: &BTreeSet<K>,
    field: &FieldPath,
    kind: EntityKind,
) -> Validated<BTreeSet<I>> {
    all(keys.iter().map(|key| {
        names.get(key).copied().ok_or_else(|| {
            vec![Refused::new(field, unknown(kind)).with_parameters([key.to_string()])]
        })
    }))
    .map(|ids| ids.into_iter().collect())
}

impl Names {
    /// The roles `refs` names, or an error on `field` for every unknown one.
    pub(super) fn roles(&self, refs: &RoleRefs, field: &FieldPath) -> Validated<BTreeSet<RoleId>> {
        all(refs
            .refs()
            .map(|role| self.role(role, field).map_err(|error| vec![error])))
        .map(|roles| roles.into_iter().collect())
    }

    pub(super) fn role(&self, role: RoleRef, field: &FieldPath) -> Result<RoleId, Refused> {
        let RoleRef { client, name } = role;
        let parameters = [
            Some(name.to_string()),
            client.as_ref().map(ToString::to_string),
        ];
        self.roles.get(&(client, name)).copied().ok_or_else(|| {
            Refused::new(field, unknown(EntityKind::Role))
                .with_parameters(parameters.into_iter().flatten())
        })
    }

    fn client(&self, client: &ClientIdentifier, field: &FieldPath) -> Result<ClientId, Refused> {
        self.clients.get(client).copied().ok_or_else(|| {
            Refused::new(field, unknown(EntityKind::Client)).with_parameters([client.to_string()])
        })
    }

    /// `alias`, unless no provider has it.
    pub(super) fn identity_provider(&self, alias: &Alias, field: &FieldPath) -> Validated<Alias> {
        self.identity_provider_id(alias, field)
            .map(|_| alias.clone())
    }

    /// The provider `alias` names, or an error on `field`.
    pub(super) fn identity_provider_id(
        &self,
        alias: &Alias,
        field: &FieldPath,
    ) -> Validated<IdentityProviderId> {
        self.identity_providers.get(alias).copied().ok_or_else(|| {
            vec![
                Refused::new(field, unknown(EntityKind::IdentityProvider))
                    .with_parameters([alias.to_string()]),
            ]
        })
    }

    /// The organization `alias` names, or an error on `field`.
    pub(super) fn organization(
        &self,
        alias: &Alias,
        field: &FieldPath,
    ) -> Validated<OrganizationId> {
        self.organizations.get(alias).copied().ok_or_else(|| {
            vec![
                Refused::new(field, unknown(EntityKind::Organization))
                    .with_parameters([alias.to_string()]),
            ]
        })
    }

    /// The group of the organization `alias` at the path `raw`, or an error on `field` when the
    /// path is malformed or unknown.
    pub(super) fn organization_group_at(
        &self,
        alias: &Alias,
        raw: &str,
        field: &FieldPath,
    ) -> Validated<GroupId> {
        parse_group_path(raw)
            .ok_or_else(|| malformed(raw, field))
            .and_then(|path| {
                self.organization_groups
                    .get(alias)
                    .and_then(|groups| groups.get(&path))
                    .copied()
                    .ok_or_else(|| {
                        vec![
                            Refused::new(field, unknown(EntityKind::Group))
                                .with_parameters([raw.to_owned()]),
                        ]
                    })
            })
    }

    /// The client `client` names, or an error on `field`.
    pub(super) fn client_at(
        &self,
        client: &ClientIdentifier,
        field: &FieldPath,
    ) -> Validated<ClientId> {
        self.client(client, field).map_err(|error| vec![error])
    }

    pub(super) fn scope(&self, scope: &ScopeName, field: &FieldPath) -> Validated<ClientScopeId> {
        self.scopes.get(scope).copied().ok_or_else(|| {
            vec![
                Refused::new(field, unknown(EntityKind::ClientScope))
                    .with_parameters([scope.to_string()]),
            ]
        })
    }

    pub(super) fn group(
        &self,
        path: &GroupPath,
        raw: &str,
        field: &FieldPath,
    ) -> Validated<GroupId> {
        self.groups.get(path).copied().ok_or_else(|| {
            vec![Refused::new(field, unknown(EntityKind::Group)).with_parameters([raw.to_owned()])]
        })
    }

    pub(super) fn scopes(
        &self,
        scopes: &BTreeSet<ScopeName>,
        field: &FieldPath,
    ) -> Validated<BTreeSet<ClientScopeId>> {
        resolved(&self.scopes, scopes, field, EntityKind::ClientScope)
    }

    pub(super) fn users(
        &self,
        users: &BTreeSet<Username>,
        field: &FieldPath,
    ) -> Validated<BTreeSet<UserId>> {
        resolved(&self.users, users, field, EntityKind::User)
    }

    pub(super) fn clients(
        &self,
        clients: &BTreeSet<ClientIdentifier>,
        field: &FieldPath,
    ) -> Validated<BTreeSet<ClientId>> {
        resolved(&self.clients, clients, field, EntityKind::Client)
    }

    pub(super) fn organizations(
        &self,
        aliases: &BTreeSet<Alias>,
        field: &FieldPath,
    ) -> Validated<BTreeSet<OrganizationId>> {
        resolved(
            &self.organizations,
            aliases,
            field,
            EntityKind::Organization,
        )
    }

    pub(super) fn policies(
        &self,
        policies: &BTreeSet<PolicyName>,
        field: &FieldPath,
    ) -> Validated<BTreeSet<PolicyId>> {
        resolved(&self.policies, policies, field, EntityKind::Policy)
    }

    /// The roles of `refs` one by one, or an error on `field` for every unknown one.
    pub(super) fn each_role(
        &self,
        refs: &BTreeSet<RoleRef>,
        field: &FieldPath,
    ) -> Validated<BTreeSet<RoleId>> {
        all(refs
            .iter()
            .map(|role| self.role(role.clone(), field).map_err(|error| vec![error])))
        .map(|roles| roles.into_iter().collect())
    }

    /// The groups at the paths `raw` holds, or an error on `field` for every malformed or
    /// unknown one.
    pub(super) fn group_paths(
        &self,
        raw: &BTreeSet<String>,
        field: &FieldPath,
    ) -> Validated<BTreeSet<GroupId>> {
        all(raw.iter().map(|raw| self.group_at(raw, field)))
            .map(|groups| groups.into_iter().collect())
    }

    /// The group at the path `raw`, or an error on `field` when it is malformed or unknown.
    pub(super) fn group_at(&self, raw: &str, field: &FieldPath) -> Validated<GroupId> {
        parse_group_path(raw)
            .ok_or_else(|| malformed(raw, field))
            .and_then(|path| self.group(&path, raw, field))
    }

    /// The mappers at `field` with their references resolved, applied to the model.
    pub(super) fn mappers(
        &self,
        mappers: &BTreeMap<MapperName, MapperDocument>,
        field: &FieldPath,
    ) -> Validated<ProtocolMappers> {
        all(mappers.iter().map(|(name, mapper)| {
            let at = field.at(name.as_str());
            mapper
                .clone()
                .resolve(
                    |role| self.role(role, &at.at(admin_field::MAPPING_ROLE)),
                    |client| self.client(&client, &at.at(admin_field::MAPPING_CLIENT)),
                )
                .map_err(|error| vec![error])
                .and_then(|resolved| {
                    resolved.apply().map_err(|errors| {
                        errors.into_iter().map(|error| error.within(&at)).collect()
                    })
                })
                .map(|applied| (name.clone(), applied))
        }))
        .map(|mappers| mappers.into_iter().collect())
    }
}

fn malformed(raw: &str, field: &FieldPath) -> Vec<Refused> {
    vec![Refused::new(
        field,
        Invalid::Malformed {
            reason: raw.to_owned(),
        },
    )]
}

/// `/a/b` as the names from the root; `None` unless every name is valid.
pub(super) fn parse_group_path(raw: &str) -> Option<GroupPath> {
    raw.strip_prefix(GROUP_PATH)?
        .split(GROUP_PATH)
        .map(|name| GroupName::parse(name).ok())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn group_paths_are_names_from_the_root() {
        let path = parse_group_path("/staff/leads").unwrap();
        assert_eq!(
            path.iter().map(GroupName::as_str).collect::<Vec<_>>(),
            ["staff", "leads"]
        );
        for malformed in ["staff", "/", "/staff//leads", ""] {
            assert_eq!(parse_group_path(malformed), None, "{malformed}");
        }
    }
}
