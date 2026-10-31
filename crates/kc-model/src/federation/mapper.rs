use serde::{Deserialize, Serialize};

use super::membership::LdapMembership;
use super::provider::{LdapAttribute, LdapVendor};
use crate::error::ValidationError;
use crate::ids::{GroupId, RoleId};
use crate::names::AttributeName;
use crate::vocabulary::{attribute, component};

/// What an LDAP provider reads into the users it imports; a component below the provider.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mapper", rename_all = "snake_case")]
pub enum LdapMapper {
    /// The user attribute `attribute` takes the values of `ldap_attribute`.
    Attribute {
        attribute: AttributeName,
        ldap_attribute: LdapAttribute,
    },
    /// The first and last name, split from `ldap_attribute` at its last space; a value
    /// without a space is the last name.
    FullName { ldap_attribute: LdapAttribute },
    /// The user attribute `attribute` is `value` for every user of the provider.
    HardcodedAttribute {
        attribute: AttributeName,
        value: String,
    },
    /// Every user of the provider has `role`.
    HardcodedRole { role: RoleId },
    /// Every user of the provider is a member of `group`.
    HardcodedGroup { group: GroupId },
    /// The entries of the provider's users hold `value` in `ldap_attribute`, written to new
    /// entries and to those holding none; the users are left as they are.
    HardcodedLdapAttribute {
        ldap_attribute: LdapAttribute,
        value: String,
    },
    /// Roles, groups or attribute values translated from the names of the user's groups.
    Membership(Box<LdapMembership>),
    /// Active Directory's account controls: users whose account is disabled there are
    /// disabled.
    AccountControl,
}

impl LdapMapper {
    /// The provider id of the mapper's kind.
    pub fn provider(&self) -> &'static str {
        match self {
            Self::Attribute { .. } => component::mapper::ATTRIBUTE,
            Self::FullName { .. } => component::mapper::FULL_NAME,
            Self::HardcodedAttribute { .. } => component::mapper::HARDCODED_ATTRIBUTE,
            Self::HardcodedRole { .. } => component::mapper::HARDCODED_ROLE,
            Self::HardcodedGroup { .. } => component::mapper::HARDCODED_GROUP,
            Self::HardcodedLdapAttribute { .. } => component::mapper::HARDCODED_LDAP_ATTRIBUTE,
            Self::Membership(_) => component::mapper::MEMBERSHIP,
            Self::AccountControl => component::mapper::ACCOUNT_CONTROL,
        }
    }

    /// The provider's username attribute names its users; no mapper sets the username. A
    /// hardcoded LDAP attribute needs a value.
    pub fn validate(&self) -> Result<(), ValidationError> {
        match self {
            Self::Attribute { attribute, .. } | Self::HardcodedAttribute { attribute, .. }
                if attribute.as_str() == attribute::USERNAME =>
            {
                Err(ValidationError::reserved(
                    component::mapper::FIELD_ATTRIBUTE,
                ))
            }
            Self::HardcodedLdapAttribute { value, .. } if value.is_empty() => {
                Err(ValidationError::empty(component::mapper::FIELD_VALUE))
            }
            Self::Membership(membership) => membership.validate(),
            _ => Ok(()),
        }
    }

    /// The mappers a new provider of `vendor` starts with, by name: the e-mail from `mail`, the
    /// first name from `givenName` and the last name from `sn`, and Active Directory's account
    /// controls for its directories.
    ///
    /// # Panics
    ///
    /// Only if the built-in attribute names stopped being valid.
    pub fn defaults(vendor: LdapVendor) -> Vec<(&'static str, Self)> {
        component::mapper::DEFAULTS
            .iter()
            .map(|(name, user_attribute, ldap_attribute)| {
                (
                    *name,
                    Self::Attribute {
                        attribute: AttributeName::parse(user_attribute)
                            .expect("built-in attribute names are valid"),
                        ldap_attribute: LdapAttribute::parse(ldap_attribute)
                            .expect("built-in LDAP attributes are valid"),
                    },
                )
            })
            .chain((vendor == LdapVendor::ActiveDirectory).then_some((
                component::mapper::ACCOUNT_CONTROL_NAME,
                Self::AccountControl,
            )))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mappers_leave_the_username_to_the_provider() {
        let attribute = |name: &str| AttributeName::parse(name).unwrap();
        let ldap = LdapAttribute::parse("cn").unwrap();
        assert!(
            LdapMapper::Attribute {
                attribute: attribute(attribute::USERNAME),
                ldap_attribute: ldap.clone(),
            }
            .validate()
            .is_err()
        );
        assert!(
            LdapMapper::HardcodedAttribute {
                attribute: attribute(attribute::USERNAME),
                value: "jane".to_owned(),
            }
            .validate()
            .is_err()
        );
        assert!(
            LdapMapper::Attribute {
                attribute: attribute("department"),
                ldap_attribute: ldap.clone(),
            }
            .validate()
            .is_ok()
        );
        assert!(
            LdapMapper::HardcodedLdapAttribute {
                ldap_attribute: ldap,
                value: String::new(),
            }
            .validate()
            .is_err(),
            "a hardcoded LDAP attribute needs a value"
        );
        let defaults = LdapMapper::defaults(LdapVendor::Other);
        assert_eq!(defaults.len(), 3);
        assert!(defaults.iter().all(|(_, mapper)| mapper.validate().is_ok()));
        let active_directory = LdapMapper::defaults(LdapVendor::ActiveDirectory);
        assert_eq!(
            active_directory.last().map(|(_, mapper)| mapper),
            Some(&LdapMapper::AccountControl)
        );
    }
}
