use kc_model::{Attributes, LdapMapper, LdapMembership, MembershipTarget, NameRule, ProviderId};

use super::mappers::LdapMappingRepresentation;
use super::membership::{MembershipTargetRepresentation, NameRuleRepresentation};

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
pub(super) fn built_in(
    mapping: LdapMappingRepresentation,
) -> Result<LdapMapper, (ProviderId, Attributes)> {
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
