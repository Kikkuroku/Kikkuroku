use std::time::Duration;

mod connection;
mod mappers;
mod mapping;
mod membership;
mod sync;

use kc_model::validation::{FieldPath, Refused, Validated, validated};
use kc_model::{
    AdminRoleMapping, Component, ComponentId, FederationEditMode, Invalid, LdapBind,
    LdapFederation, LdapVendor, NewUsers, StatusChecks,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::yes;
use crate::vocabulary::federation as member;

use self::connection::seconds;
pub use self::connection::{
    LdapBindRepresentation, LdapConnectionRepresentation, LdapUsersRepresentation,
};
pub use self::mappers::{LdapMapperRepresentation, LdapMappingRepresentation, MapperReference};
pub use self::membership::{MembershipTargetRepresentation, NameRuleRepresentation};
use self::sync::SyncRepresentation;

/// An LDAP user federation provider of the realm.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UserFederationRepresentation {
    /// Read-only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<ComponentId>,
    pub name: String,
    #[serde(default = "yes")]
    pub enabled: bool,
    /// Providers are asked in ascending priority.
    #[serde(default)]
    pub priority: i32,
    pub connection: LdapConnectionRepresentation,
    pub users: LdapUsersRepresentation,
    #[serde(default)]
    pub edit_mode: FederationEditMode,
    #[serde(default)]
    pub vendor: LdapVendor,
    /// E-mail addresses read from the directory count as verified.
    #[serde(default)]
    pub trust_email: bool,
    /// Whether mappers may grant the realm's admin roles; only realm admins allow it.
    #[serde(default)]
    pub admin_roles: AdminRoleMapping,
    /// How often the realm reads the provider's users ahead of their logins.
    #[serde(default)]
    pub sync: SyncRepresentation,
    /// Where the users the realm creates go while the provider is writable.
    #[serde(default)]
    pub new_users: NewUsers,
    /// The directory is asked about a user holding sessions at most once in this time.
    #[serde(default = "default_status_recheck")]
    pub status_recheck_seconds: u32,
    /// How long the directory's last confirmation of a user stands while it cannot be
    /// reached; refreshes and single sign-on are refused after it.
    #[serde(default = "default_status_grace")]
    pub status_grace_seconds: u32,
}

fn default_status_recheck() -> u32 {
    whole_seconds(StatusChecks::DEFAULT_RECHECK)
}

fn default_status_grace() -> u32 {
    whole_seconds(StatusChecks::DEFAULT_GRACE)
}

fn whole_seconds(period: Duration) -> u32 {
    u32::try_from(period.as_secs()).unwrap_or(u32::MAX)
}

impl UserFederationRepresentation {
    /// The representation of `component`; none for components of other kinds.
    pub fn of(component: &Component) -> Option<Self> {
        let federation = component.config.ldap_federation()?;
        let connection = &federation.connection;
        let users = &federation.users;
        Some(Self {
            id: Some(component.id),
            name: component.name.clone(),
            enabled: federation.enabled,
            priority: federation.priority,
            connection: LdapConnectionRepresentation {
                urls: connection.urls.clone(),
                transport: connection.transport,
                trusted_certificates: connection
                    .trusted_certificates
                    .iter()
                    .map(|certificate| certificate.as_str().to_owned())
                    .collect(),
                bind: match &connection.bind {
                    LdapBind::Anonymous => LdapBindRepresentation::Anonymous,
                    LdapBind::Simple { name, .. } => LdapBindRepresentation::Simple {
                        name: name.clone(),
                        password: None,
                    },
                },
                connect_timeout_seconds: seconds(connection.connect_timeout),
                read_timeout_seconds: seconds(connection.read_timeout),
                page_size: connection.page_size,
                pool_size: connection.pool_size,
            },
            users: LdapUsersRepresentation {
                dn: users.dn.clone(),
                scope: users.scope,
                object_classes: users.object_classes.clone(),
                filter: users.filter.clone(),
                username_attribute: users.username_attribute.clone(),
                rdn_attribute: users.rdn_attribute.clone(),
                uuid_attribute: users.uuid_attribute.clone(),
            },
            edit_mode: federation.edit_mode,
            vendor: federation.vendor,
            trust_email: federation.trust_email,
            admin_roles: federation.admin_roles,
            sync: federation.sync.into(),
            new_users: federation.new_users,
            status_recheck_seconds: whole_seconds(federation.status.recheck),
            status_grace_seconds: whole_seconds(federation.status.grace),
        })
    }

    /// The provider's settings; a simple bind without a password keeps the one of `current`
    /// when that binds by the same name to the same servers.
    pub fn settings(&self, current: Option<&LdapFederation>) -> Validated<LdapFederation> {
        let named = (!self.name.trim().is_empty())
            .then_some(())
            .ok_or_else(|| Refused::new(FieldPath::member(member::NAME), Invalid::Required));
        let classes = (!self.users.object_classes.is_empty())
            .then_some(())
            .ok_or_else(|| {
                Refused::new(
                    FieldPath::member(member::USERS).at(member::OBJECT_CLASSES),
                    Invalid::Required,
                )
            });
        let bind = self.bind(current);
        let connection = bind.clone().and_then(|bind| {
            let connection = self.connection(bind);
            connection
                .validate()
                .map(|()| connection)
                .map_err(|err| Refused::new(FieldPath::member(member::CONNECTION), err))
        });
        let refusals: Vec<Refused> = [named.err(), classes.err(), connection.clone().err()]
            .into_iter()
            .flatten()
            .collect();
        let connection =
            validated((), refusals).and_then(|()| connection.map_err(|err| vec![err]))?;
        Ok(LdapFederation {
            enabled: self.enabled,
            priority: self.priority,
            edit_mode: self.edit_mode,
            vendor: self.vendor,
            trust_email: self.trust_email,
            admin_roles: self.admin_roles,
            sync: self.sync.into(),
            new_users: self.new_users,
            status: StatusChecks {
                recheck: Duration::from_secs(u64::from(self.status_recheck_seconds)),
                grace: Duration::from_secs(u64::from(self.status_grace_seconds)),
            },
            ..LdapFederation::new(connection, self.users())
        })
    }
}
