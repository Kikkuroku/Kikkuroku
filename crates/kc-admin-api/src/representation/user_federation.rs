use std::num::{NonZeroU16, NonZeroU32};
use std::time::Duration;

use kc_model::validation::{FieldPath, Refused, Validated, validated};
use kc_model::vocabulary::component;
use kc_model::{
    AdminRoleMapping, AttributeName, Attributes, ClientIdentifier, Component, ComponentConfig,
    ComponentId, CustomComponent, FederationEditMode, FederationSync, GroupEntries, GroupId,
    GroupMember, Invalid, LdapAttribute, LdapBind, LdapBindName, LdapConnection, LdapDn,
    LdapFederation, LdapMapper, LdapMembership, LdapScope, LdapTransport, LdapUrl, LdapUsers,
    LdapVendor, MembershipEdits, MembershipSource, MembershipTarget, NamePattern, NameRule,
    Nesting, NewUsers, ProviderId, RealmContext, RoleId, Secret, Selection, X509Certificate,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::yes;
use crate::vocabulary::federation as member;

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
}

/// Sync periods in seconds; a sync without one does not run on its own.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SyncRepresentation {
    /// Every user, deleting the copies of those the provider no longer has.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub full_every_seconds: Option<NonZeroU32>,
    /// The users the provider changed within the period.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub changed_every_seconds: Option<NonZeroU32>,
}

impl From<FederationSync> for SyncRepresentation {
    fn from(sync: FederationSync) -> Self {
        let seconds = |period: Option<Duration>| {
            period.and_then(|period| {
                u32::try_from(period.as_secs())
                    .ok()
                    .and_then(NonZeroU32::new)
            })
        };
        Self {
            full_every_seconds: seconds(sync.full_every),
            changed_every_seconds: seconds(sync.changed_every),
        }
    }
}

impl From<SyncRepresentation> for FederationSync {
    fn from(sync: SyncRepresentation) -> Self {
        let period = |seconds: Option<NonZeroU32>| {
            seconds.map(|seconds| Duration::from_secs(u64::from(seconds.get())))
        };
        Self {
            full_every: period(sync.full_every_seconds),
            changed_every: period(sync.changed_every_seconds),
        }
    }
}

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

fn connect_timeout() -> NonZeroU32 {
    seconds(LdapConnection::new(Vec::new(), LdapBind::Anonymous).connect_timeout)
}

fn read_timeout() -> NonZeroU32 {
    seconds(LdapConnection::new(Vec::new(), LdapBind::Anonymous).read_timeout)
}

fn pool_size() -> NonZeroU16 {
    LdapConnection::new(Vec::new(), LdapBind::Anonymous).pool_size
}

fn seconds(duration: Duration) -> NonZeroU32 {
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
            ..LdapFederation::new(connection, self.users())
        })
    }

    /// Whether these settings reach the servers `current` reaches, as `current` trusts them:
    /// the same URLs, transport and trusted certificates. A kept password goes nowhere else.
    fn same_destination(&self, current: &LdapFederation) -> bool {
        let next = self.connection(LdapBind::Anonymous);
        next.urls == current.connection.urls
            && next.transport == current.connection.transport
            && next.trusted_certificates == current.connection.trusted_certificates
    }

    fn bind(&self, current: Option<&LdapFederation>) -> Result<LdapBind, Refused> {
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

    fn connection(&self, bind: LdapBind) -> LdapConnection {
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

    fn users(&self) -> LdapUsers {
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

/// What an LDAP provider reads into its users.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LdapMapperRepresentation {
    /// Read-only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<ComponentId>,
    pub name: String,
    pub mapper: LdapMappingRepresentation,
}

/// A role or group a mapper names, with the place naming it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MapperReference {
    Role(FieldPath, RoleId),
    Group(FieldPath, GroupId),
}

/// What a mapper does.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(
    tag = "type",
    rename_all = "snake_case",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub enum LdapMappingRepresentation {
    /// The user attribute `attribute` takes the values of `ldap_attribute`.
    Attribute {
        attribute: AttributeName,
        ldap_attribute: LdapAttribute,
    },
    /// First and last name split from `ldap_attribute` at its last space.
    FullName { ldap_attribute: LdapAttribute },
    /// The user attribute `attribute` is `value` for every user.
    HardcodedAttribute {
        attribute: AttributeName,
        value: String,
    },
    /// Every user has `role`.
    HardcodedRole { role: RoleId },
    /// Every user is a member of `group`.
    HardcodedGroup { group: GroupId },
    /// The users' entries hold `value` in `ldapAttribute`, written to new entries and to those
    /// holding none.
    HardcodedLdapAttribute {
        ldap_attribute: LdapAttribute,
        value: String,
    },
    /// Roles, groups or attribute values translated from the names of the user's groups.
    Membership {
        /// Where the names of the user's groups come from.
        source: MembershipSourceRepresentation,
        /// Tried in order; a name takes the translation of the first rule matching it.
        rules: Vec<NameRuleRepresentation>,
        target: MembershipTargetRepresentation,
        #[serde(default)]
        selection: Selection,
        /// Where the realm's changes to the translated roles or groups go.
        #[serde(default)]
        edits: MembershipEdits,
    },
    /// Active Directory's account controls disable users whose account is disabled there.
    AccountControl,
    /// A mapper of the kind an extension registered as `provider`.
    Custom {
        provider: ProviderId,
        #[serde(default)]
        config: Attributes,
    },
}

/// Where a membership mapper finds the names of a user's groups.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(
    tag = "from",
    rename_all = "snake_case",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub enum MembershipSourceRepresentation {
    /// An attribute of the user's entry listing their groups' distinguished names, e.g.
    /// `memberOf`, each group named by `nameAttribute` of its first relative name.
    UserAttribute {
        attribute: LdapAttribute,
        name_attribute: LdapAttribute,
    },
    /// Group entries naming the user, each named by its `nameAttribute`.
    GroupEntries {
        dn: LdapDn,
        #[serde(default)]
        scope: LdapScope,
        /// At least one.
        object_classes: Vec<LdapAttribute>,
        /// The groups' attribute naming their members, e.g. `member` or `memberUid`.
        member_attribute: LdapAttribute,
        member: GroupMemberRepresentation,
        name_attribute: LdapAttribute,
        /// `transitive`: also the groups containing them (Active Directory), for members by
        /// distinguished name.
        #[serde(default)]
        nesting: Nesting,
    },
}

/// How a group names its members.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "by", rename_all = "snake_case", deny_unknown_fields)]
pub enum GroupMemberRepresentation {
    Dn,
    /// By this attribute of the user's entry, e.g. `uid`.
    Attribute {
        attribute: LdapAttribute,
    },
}

impl From<MembershipSource> for MembershipSourceRepresentation {
    fn from(source: MembershipSource) -> Self {
        match source {
            MembershipSource::UserAttribute {
                attribute,
                name_attribute,
            } => Self::UserAttribute {
                attribute,
                name_attribute,
            },
            MembershipSource::GroupEntries(groups) => Self::GroupEntries {
                dn: groups.dn,
                scope: groups.scope,
                object_classes: groups.object_classes,
                member_attribute: groups.member_attribute,
                member: match groups.member {
                    GroupMember::Dn => GroupMemberRepresentation::Dn,
                    GroupMember::Attribute { attribute } => {
                        GroupMemberRepresentation::Attribute { attribute }
                    }
                },
                name_attribute: groups.name_attribute,
                nesting: groups.nesting,
            },
        }
    }
}

impl From<MembershipSourceRepresentation> for MembershipSource {
    fn from(source: MembershipSourceRepresentation) -> Self {
        match source {
            MembershipSourceRepresentation::UserAttribute {
                attribute,
                name_attribute,
            } => Self::UserAttribute {
                attribute,
                name_attribute,
            },
            MembershipSourceRepresentation::GroupEntries {
                dn,
                scope,
                object_classes,
                member_attribute,
                member,
                name_attribute,
                nesting,
            } => Self::GroupEntries(GroupEntries {
                dn,
                scope,
                object_classes,
                member_attribute,
                member: match member {
                    GroupMemberRepresentation::Dn => GroupMember::Dn,
                    GroupMemberRepresentation::Attribute { attribute } => {
                        GroupMember::Attribute { attribute }
                    }
                },
                name_attribute,
                nesting,
            }),
        }
    }
}

/// How group names translate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "match", rename_all = "snake_case", deny_unknown_fields)]
pub enum NameRuleRepresentation {
    /// The group called exactly `name` translates to `target`.
    Exact { name: String, target: String },
    /// A name the whole `pattern` matches translates to `template`, with `$1` or `${name}`
    /// filled from its captures.
    Pattern {
        pattern: NamePattern,
        template: String,
    },
}

/// What translated names name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum MembershipTargetRepresentation {
    RealmRole,
    /// Roles of the client with this `clientId`.
    ClientRole {
        client: ClientIdentifier,
    },
    /// Groups by path, e.g. `/parent/child`.
    Group,
    Attribute {
        attribute: AttributeName,
    },
}

impl LdapMapperRepresentation {
    /// The representation of `component`; none for components that are no LDAP mapper.
    pub fn of(component: &Component) -> Option<Self> {
        let mapper = match &component.config {
            ComponentConfig::LdapMapper(mapper) => LdapMappingRepresentation::from(mapper.clone()),
            ComponentConfig::Custom(custom)
                if custom.provider_type.as_str() == component::LDAP_MAPPER =>
            {
                LdapMappingRepresentation::Custom {
                    provider: custom.provider.clone(),
                    config: custom.config.clone(),
                }
            }
            _ => return None,
        };
        Some(Self {
            id: Some(component.id),
            name: component.name.clone(),
            mapper,
        })
    }

    /// The component of the mapper `id` below `provider`.
    pub fn component(
        &self,
        id: ComponentId,
        realm: RealmContext,
        provider: ComponentId,
    ) -> Validated<Component> {
        let named = (!self.name.trim().is_empty())
            .then_some(())
            .ok_or_else(|| Refused::new(FieldPath::member(member::NAME), Invalid::Required));
        let config = self.config();
        let refusals: Vec<Refused> = [named.err(), config.clone().err()]
            .into_iter()
            .flatten()
            .collect();
        validated((), refusals)?;
        let config = config.map_err(|err| vec![err])?;
        Ok(Component::new(id, realm, self.name.trim(), config).child_of(provider))
    }

    fn config(&self) -> Result<ComponentConfig, Refused> {
        let at = FieldPath::member(member::MAPPER);
        match built_in(self.mapper.clone()) {
            Ok(mapper) => mapper
                .validate()
                .map(|()| mapper.into())
                .map_err(|err| Refused::new(at, err)),
            Err((provider, config)) => {
                let provider_type = ProviderId::parse(component::LDAP_MAPPER)
                    .map_err(|err| Refused::new(at, err))?;
                Ok(CustomComponent {
                    config,
                    ..CustomComponent::new(provider_type, provider)
                }
                .into())
            }
        }
    }

    /// The role or group the mapper names, at its place.
    pub fn reference(&self) -> Option<MapperReference> {
        let at = FieldPath::member(member::MAPPER);
        match &self.mapper {
            LdapMappingRepresentation::HardcodedRole { role } => {
                Some(MapperReference::Role(at.at(member::ROLE), *role))
            }
            LdapMappingRepresentation::HardcodedGroup { group } => {
                Some(MapperReference::Group(at.at(member::GROUP), *group))
            }
            _ => None,
        }
    }
}

impl From<LdapMapper> for LdapMappingRepresentation {
    fn from(mapper: LdapMapper) -> Self {
        match mapper {
            LdapMapper::Attribute {
                attribute,
                ldap_attribute,
            } => Self::Attribute {
                attribute,
                ldap_attribute,
            },
            LdapMapper::FullName { ldap_attribute } => Self::FullName { ldap_attribute },
            LdapMapper::HardcodedAttribute { attribute, value } => {
                Self::HardcodedAttribute { attribute, value }
            }
            LdapMapper::HardcodedRole { role } => Self::HardcodedRole { role },
            LdapMapper::HardcodedGroup { group } => Self::HardcodedGroup { group },
            LdapMapper::HardcodedLdapAttribute {
                ldap_attribute,
                value,
            } => Self::HardcodedLdapAttribute {
                ldap_attribute,
                value,
            },
            LdapMapper::Membership(membership) => Self::Membership {
                source: membership.source.into(),
                rules: membership
                    .rules
                    .into_iter()
                    .map(|rule| match rule {
                        NameRule::Exact { name, target } => {
                            NameRuleRepresentation::Exact { name, target }
                        }
                        NameRule::Pattern { pattern, template } => {
                            NameRuleRepresentation::Pattern { pattern, template }
                        }
                    })
                    .collect(),
                target: match membership.target {
                    MembershipTarget::RealmRole => MembershipTargetRepresentation::RealmRole,
                    MembershipTarget::ClientRole { client } => {
                        MembershipTargetRepresentation::ClientRole { client }
                    }
                    MembershipTarget::Group => MembershipTargetRepresentation::Group,
                    MembershipTarget::Attribute { attribute } => {
                        MembershipTargetRepresentation::Attribute { attribute }
                    }
                },
                selection: membership.selection,
                edits: membership.edits,
            },
            LdapMapper::AccountControl => Self::AccountControl,
        }
    }
}

/// The built-in mapper `mapping` describes, or the provider and settings of an extension's.
fn built_in(mapping: LdapMappingRepresentation) -> Result<LdapMapper, (ProviderId, Attributes)> {
    Ok(match mapping {
        LdapMappingRepresentation::Attribute {
            attribute,
            ldap_attribute,
        } => LdapMapper::Attribute {
            attribute,
            ldap_attribute,
        },
        LdapMappingRepresentation::FullName { ldap_attribute } => {
            LdapMapper::FullName { ldap_attribute }
        }
        LdapMappingRepresentation::HardcodedAttribute { attribute, value } => {
            LdapMapper::HardcodedAttribute { attribute, value }
        }
        LdapMappingRepresentation::HardcodedRole { role } => LdapMapper::HardcodedRole { role },
        LdapMappingRepresentation::HardcodedGroup { group } => LdapMapper::HardcodedGroup { group },
        LdapMappingRepresentation::HardcodedLdapAttribute {
            ldap_attribute,
            value,
        } => LdapMapper::HardcodedLdapAttribute {
            ldap_attribute,
            value,
        },
        LdapMappingRepresentation::Membership {
            source,
            rules,
            target,
            selection,
            edits,
        } => LdapMapper::Membership(Box::new(LdapMembership {
            source: source.into(),
            rules: rules
                .into_iter()
                .map(|rule| match rule {
                    NameRuleRepresentation::Exact { name, target } => {
                        NameRule::Exact { name, target }
                    }
                    NameRuleRepresentation::Pattern { pattern, template } => {
                        NameRule::Pattern { pattern, template }
                    }
                })
                .collect(),
            target: match target {
                MembershipTargetRepresentation::RealmRole => MembershipTarget::RealmRole,
                MembershipTargetRepresentation::ClientRole { client } => {
                    MembershipTarget::ClientRole { client }
                }
                MembershipTargetRepresentation::Group => MembershipTarget::Group,
                MembershipTargetRepresentation::Attribute { attribute } => {
                    MembershipTarget::Attribute { attribute }
                }
            },
            selection,
            edits,
        })),
        LdapMappingRepresentation::AccountControl => LdapMapper::AccountControl,
        LdapMappingRepresentation::Custom { provider, config } => return Err((provider, config)),
    })
}
