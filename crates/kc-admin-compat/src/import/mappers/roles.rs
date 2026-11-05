//! Keycloak mappers of the token's roles.

use kc_admin_api::representation::MappingRepresentation;
use kc_admin_api::transfer::RoleRef;
use kc_model::{ClientIdentifier, RoleName};

use super::config::{Config, Refused};
use super::{KcMapperType, Mapping};
use crate::vocabulary::mapper::{config, kind, role};

pub(super) struct RealmRoles;

impl KcMapperType for RealmRoles {
    fn id(&self) -> &'static str {
        kind::REALM_ROLES
    }

    fn mapping(&self, config: Config<'_>) -> Result<Mapping, Refused> {
        Ok(MappingRepresentation::RealmRoles {
            claim: config.claim_path()?,
            prefix: config.value(config::REALM_ROLE_PREFIX).map(str::to_owned),
        })
    }
}

pub(super) struct ClientRoles;

impl KcMapperType for ClientRoles {
    fn id(&self) -> &'static str {
        kind::CLIENT_ROLES
    }

    fn mapping(&self, config: Config<'_>) -> Result<Mapping, Refused> {
        Ok(MappingRepresentation::ClientRoles {
            claim: config.claim_path()?,
            client: config
                .value(config::CLIENT_ROLE_CLIENT)
                .map(|client| client_id(client, config::CLIENT_ROLE_CLIENT))
                .transpose()?,
            prefix: config.value(config::CLIENT_ROLE_PREFIX).map(str::to_owned),
        })
    }
}

pub(super) struct HardcodedRole;

impl KcMapperType for HardcodedRole {
    fn id(&self) -> &'static str {
        kind::HARDCODED_ROLE
    }

    fn mapping(&self, config: Config<'_>) -> Result<Mapping, Refused> {
        Ok(MappingRepresentation::HardcodedRole {
            role: role_ref(config.required(config::ROLE)?)?,
        })
    }
}

pub(super) struct RoleRename;

impl KcMapperType for RoleRename {
    fn id(&self) -> &'static str {
        kind::ROLE_NAME
    }

    fn mapping(&self, config: Config<'_>) -> Result<Mapping, Refused> {
        Ok(MappingRepresentation::RoleRename {
            role: role_ref(config.required(config::ROLE)?)?,
            name: RoleName::parse(config.required(config::NEW_ROLE_NAME)?)
                .map_err(|_| Refused::Invalid(config::NEW_ROLE_NAME))?,
        })
    }
}

/// A client by the `clientId` the configuration's `key` gives.
pub(super) fn client_id(raw: &str, key: &'static str) -> Result<ClientIdentifier, Refused> {
    ClientIdentifier::parse(raw).map_err(|_| Refused::Invalid(key))
}

/// A role as Keycloak names it: `name`, or `clientId.name` split at the last dot.
fn role_ref(raw: &str) -> Result<RoleRef, Refused> {
    let invalid = || Refused::Invalid(config::ROLE);
    let (client, name) = raw
        .rsplit_once(role::CLIENT_SEPARATOR)
        .map_or((None, raw), |(client, name)| (Some(client), name));
    Ok(RoleRef {
        client: client
            .map(ClientIdentifier::parse)
            .transpose()
            .map_err(|_| invalid())?,
        name: RoleName::parse(name).map_err(|_| invalid())?,
    })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;

    #[test]
    fn roles_are_named_by_client_and_name_split_at_the_last_dot() {
        let client = role_ref("shop.v2.admin").unwrap();
        assert_eq!(client.client.unwrap().as_str(), "shop.v2");
        assert_eq!(client.name.as_str(), "admin");
        let realm = role_ref("auditor").unwrap();
        assert_eq!(realm.client, None);
        assert_eq!(realm.name.as_str(), "auditor");
    }

    #[test]
    fn renames_need_the_new_name() {
        let pairs: BTreeMap<String, String> =
            [(config::ROLE.to_owned(), "auditor".to_owned())].into();
        assert_eq!(
            RoleRename.mapping(Config(&pairs)),
            Err(Refused::Missing(config::NEW_ROLE_NAME))
        );
    }
}
