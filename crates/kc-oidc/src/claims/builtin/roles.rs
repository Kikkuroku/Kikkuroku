use kc_model::{ClientRolesClaim, HardcodedRole, RealmRolesClaim, RoleRename};
use serde_json::Value;

use crate::claims::mapped::MappedToken;
use crate::claims::mapper::{ClaimMapper, RoleGrant, RoleMapper};
use crate::claims::subject::{GrantedRole, TokenSubject};

impl ClaimMapper for RealmRolesClaim {
    fn map(&self, token: MappedToken, subject: &TokenSubject) -> MappedToken {
        match role_names(subject.realm_roles(), self.prefix.as_deref()) {
            Some(names) => token.with_claim(&self.claim, names, true),
            None => token,
        }
    }
}

impl ClaimMapper for ClientRolesClaim {
    fn map(&self, token: MappedToken, subject: &TokenSubject) -> MappedToken {
        subject
            .client_roles()
            .into_iter()
            .filter(|((_, id), _)| self.client.is_none_or(|only| only == *id))
            .fold(token, |token, ((client_id, _), roles)| {
                match role_names(roles, self.prefix.as_deref()) {
                    Some(names) => token.with_claim(
                        &self
                            .claim
                            .substitute(Self::CLIENT_ID_PLACEHOLDER, client_id.as_str()),
                        names,
                        true,
                    ),
                    None => token,
                }
            })
    }
}

fn role_names<'a>(
    roles: impl IntoIterator<Item = &'a GrantedRole>,
    prefix: Option<&str>,
) -> Option<Value> {
    let names: Vec<Value> = roles
        .into_iter()
        .map(|role| Value::String(format!("{}{}", prefix.unwrap_or_default(), role.name)))
        .collect();
    (!names.is_empty()).then_some(Value::Array(names))
}

impl RoleMapper for HardcodedRole {
    fn map_roles(&self, grant: RoleGrant) -> RoleGrant {
        RoleGrant {
            roles: grant.roles.into_iter().chain([self.role]).collect(),
            ..grant
        }
    }
}

impl RoleMapper for RoleRename {
    fn map_roles(&self, grant: RoleGrant) -> RoleGrant {
        RoleGrant {
            renamed: grant
                .renamed
                .into_iter()
                .chain([(self.role, self.name.clone())])
                .collect(),
            ..grant
        }
    }
}
