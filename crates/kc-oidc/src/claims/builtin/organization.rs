use std::collections::{BTreeMap, BTreeSet};

use kc_model::vocabulary::claim::organization as member;
use kc_model::{OrganizationDetail, OrganizationFormat, OrganizationsClaim};
use serde_json::{Map, Value, json};

use crate::claims::mapped::MappedToken;
use crate::claims::mapper::ClaimMapper;
use crate::claims::subject::{
    GrantedRole, RoleOwner, SubjectData, SubjectOrganization, TokenSubject,
};

impl ClaimMapper for OrganizationsClaim {
    fn map(&self, token: MappedToken, subject: &TokenSubject) -> MappedToken {
        if subject.organizations.is_empty() {
            return token;
        }
        let value = match &self.format {
            OrganizationFormat::Aliases => Value::Array(
                subject
                    .organizations
                    .iter()
                    .map(|entry| Value::String(entry.organization.alias.to_string()))
                    .collect(),
            ),
            OrganizationFormat::Detailed { details } => Value::Object(
                subject
                    .organizations
                    .iter()
                    .map(|entry| {
                        let alias = entry.organization.alias.to_string();
                        (alias, Value::Object(detailed(entry, details)))
                    })
                    .collect(),
            ),
        };
        token.with_claim(&self.claim, value, false)
    }

    fn needs(&self) -> BTreeSet<SubjectData> {
        let details = [
            (OrganizationDetail::Groups, SubjectData::OrganizationGroups),
            (OrganizationDetail::Roles, SubjectData::OrganizationRoles),
        ]
        .into_iter()
        .filter(|(detail, _)| self.format.includes(*detail))
        .map(|(_, data)| data);
        [SubjectData::Organizations]
            .into_iter()
            .chain(details)
            .collect()
    }
}

/// The entry of `organization` in a detailed claim.
fn detailed(
    organization: &SubjectOrganization,
    details: &BTreeSet<OrganizationDetail>,
) -> Map<String, Value> {
    details
        .iter()
        .flat_map(|detail| part(*detail).members(organization))
        .collect()
}

/// The members one kind of detail adds to an organization's entry.
trait DetailPart: Sync {
    fn members(&self, organization: &SubjectOrganization) -> Vec<(String, Value)>;
}

fn part(detail: OrganizationDetail) -> &'static dyn DetailPart {
    match detail {
        OrganizationDetail::Id => &Id,
        OrganizationDetail::Attributes => &Attributes,
        OrganizationDetail::Groups => &Groups,
        OrganizationDetail::Roles => &Roles,
    }
}

struct Id;

impl DetailPart for Id {
    fn members(&self, organization: &SubjectOrganization) -> Vec<(String, Value)> {
        vec![(
            member::ID.to_owned(),
            organization.organization.id.to_string().into(),
        )]
    }
}

struct Attributes;

impl DetailPart for Attributes {
    fn members(&self, organization: &SubjectOrganization) -> Vec<(String, Value)> {
        organization
            .organization
            .attributes
            .iter()
            .map(|(name, values)| (name.clone(), json!(values)))
            .collect()
    }
}

struct Groups;

impl DetailPart for Groups {
    fn members(&self, organization: &SubjectOrganization) -> Vec<(String, Value)> {
        vec![(member::GROUPS.to_owned(), json!(organization.groups))]
    }
}

/// Realm roles under `realm_access`, client roles under `resource_access` by client, as in
/// access tokens; nothing when the organization grants none.
struct Roles;

impl DetailPart for Roles {
    fn members(&self, organization: &SubjectOrganization) -> Vec<(String, Value)> {
        let realm: Vec<&str> = organization
            .roles
            .iter()
            .filter(|role| role.owner == RoleOwner::Realm)
            .map(|role| role.name.as_str())
            .collect();
        let clients: BTreeMap<&str, Vec<&str>> = organization
            .roles
            .iter()
            .filter_map(|role| {
                role.client()
                    .map(|(client_id, _)| (client_id.as_str(), role))
            })
            .fold(BTreeMap::new(), |clients, (client_id, role)| {
                with_role(clients, client_id, role)
            });
        let realm_access = (!realm.is_empty()).then(|| {
            (
                member::REALM_ACCESS.to_owned(),
                json!({ member::ROLES: realm }),
            )
        });
        let resource_access = (!clients.is_empty()).then(|| {
            let access: Map<String, Value> = clients
                .into_iter()
                .map(|(client_id, roles)| (client_id.to_owned(), json!({ member::ROLES: roles })))
                .collect();
            (member::RESOURCE_ACCESS.to_owned(), Value::Object(access))
        });
        realm_access.into_iter().chain(resource_access).collect()
    }
}

fn with_role<'a>(
    clients: BTreeMap<&'a str, Vec<&'a str>>,
    client_id: &'a str,
    role: &'a GrantedRole,
) -> BTreeMap<&'a str, Vec<&'a str>> {
    let roles = clients
        .get(client_id)
        .into_iter()
        .flatten()
        .copied()
        .chain([role.name.as_str()])
        .collect();
    clients.into_iter().chain([(client_id, roles)]).collect()
}
