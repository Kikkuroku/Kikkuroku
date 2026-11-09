use std::num::{NonZeroU16, NonZeroU32};
use std::time::Duration;

use kc_model::validation::{FieldPath, Refused};
use kc_model::{
    Invalid, LdapAttribute, LdapBind, LdapBindName, LdapConnection, LdapDn, LdapFederation,
    LdapScope, LdapTransport, LdapUrl, LdapUsers, Secret, X509Certificate,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::vocabulary::federation as member;

use super::UserFederationRepresentation;

/// Where and how the realm reaches the directory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LdapConnectionRepresentation {
    /// Tried in order until one connects.
    pub urls: Vec<LdapUrl>,
    #[serde(default)]
    pub transport: LdapTransport,
    /// Certificates TLS trusts, as base64 DER; the public web's roots when empty.
    #[serde(default)]
    pub trusted_certificates: Vec<String>,
    pub bind: LdapBindRepresentation,
    #[serde(default = "connect_timeout")]
    pub connect_timeout_seconds: NonZeroU32,
    /// How long one operation may take.
    #[serde(default = "read_timeout")]
    pub read_timeout_seconds: NonZeroU32,
    /// Searches ask for pages of this many entries; without it, for all at once.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub page_size: Option<NonZeroU32>,
    #[serde(default = "pool_size")]
    pub pool_size: NonZeroU16,
}

pub(super) fn connect_timeout() -> NonZeroU32 {
    seconds(LdapConnection::new(Vec::new(), LdapBind::Anonymous).connect_timeout)
}

pub(super) fn read_timeout() -> NonZeroU32 {
    seconds(LdapConnection::new(Vec::new(), LdapBind::Anonymous).read_timeout)
}

pub(super) fn pool_size() -> NonZeroU16 {
    LdapConnection::new(Vec::new(), LdapBind::Anonymous).pool_size
}

pub(super) fn seconds(duration: Duration) -> NonZeroU32 {
    u32::try_from(duration.as_secs())
        .ok()
        .and_then(NonZeroU32::new)
        .unwrap_or(NonZeroU32::MIN)
}

/// Who the realm binds as.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(
    tag = "type",
    rename_all = "snake_case",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub enum LdapBindRepresentation {
    Anonymous,
    Simple {
        name: LdapBindName,
        /// Write-only; a provider binding by name already keeps its password without one.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[schemars(extend("writeOnly" = true))]
        password: Option<String>,
    },
}

/// Where the directory keeps its users and how their entries are read.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LdapUsersRepresentation {
    /// The base of user searches.
    pub dn: LdapDn,
    #[serde(default)]
    pub scope: LdapScope,
    /// At least one.
    pub object_classes: Vec<LdapAttribute>,
    /// A further filter users match, as written (RFC 4515).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filter: Option<String>,
    pub username_attribute: LdapAttribute,
    pub rdn_attribute: LdapAttribute,
    pub uuid_attribute: LdapAttribute,
}

impl UserFederationRepresentation {
    /// Whether these settings reach the servers `current` reaches, as `current` trusts them:
    /// the same URLs, transport and trusted certificates. A kept password goes nowhere else.
    fn same_destination(&self, current: &LdapFederation) -> bool {
        let next = self.connection(LdapBind::Anonymous);
        next.urls == current.connection.urls
            && next.transport == current.connection.transport
            && next.trusted_certificates == current.connection.trusted_certificates
    }

    pub(super) fn bind(&self, current: Option<&LdapFederation>) -> Result<LdapBind, Refused> {
        match &self.connection.bind {
            LdapBindRepresentation::Anonymous => Ok(LdapBind::Anonymous),
            LdapBindRepresentation::Simple { name, password } => password
                .as_ref()
                .filter(|password| !password.is_empty())
                .map(Secret::new)
                .or_else(|| {
                    current.and_then(|current| match &current.connection.bind {
                        LdapBind::Simple {
                            name: kept,
                            password,
                        } if kept == name && self.same_destination(current) => {
                            Some(password.clone())
                        }
                        _ => None,
                    })
                })
                .map(|password| LdapBind::Simple {
                    name: name.clone(),
                    password,
                })
                .ok_or_else(|| {
                    Refused::new(
                        FieldPath::member(member::CONNECTION)
                            .at(member::BIND)
                            .at(member::PASSWORD),
                        Invalid::Required,
                    )
                }),
        }
    }

    pub(super) fn connection(&self, bind: LdapBind) -> LdapConnection {
        let given = &self.connection;
        LdapConnection {
            transport: given.transport,
            trusted_certificates: given
                .trusted_certificates
                .iter()
                .map(X509Certificate::new)
                .collect(),
            connect_timeout: Duration::from_secs(u64::from(given.connect_timeout_seconds.get())),
            read_timeout: Duration::from_secs(u64::from(given.read_timeout_seconds.get())),
            page_size: given.page_size,
            pool_size: given.pool_size,
            ..LdapConnection::new(given.urls.clone(), bind)
        }
    }

    pub(super) fn users(&self) -> LdapUsers {
        let users = &self.users;
        LdapUsers {
            dn: users.dn.clone(),
            scope: users.scope,
            object_classes: users.object_classes.clone(),
            filter: users.filter.clone(),
            username_attribute: users.username_attribute.clone(),
            rdn_attribute: users.rdn_attribute.clone(),
            uuid_attribute: users.uuid_attribute.clone(),
        }
    }
}
