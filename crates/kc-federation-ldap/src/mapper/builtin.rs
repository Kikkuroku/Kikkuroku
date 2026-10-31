use kc_federation::{FederatedUser, FederationError, FederationErrorKind, FederationResult};
use kc_model::vocabulary::attribute;
use kc_model::{Component, GroupId, LdapMapper, RoleId};

use super::membership::MembershipMapper;
use super::{EntryMapper, MapperKind};
use crate::entry::Entry;
use crate::vocabulary::user::{self, FULL_NAME_SEPARATOR};

/// The built-in kinds of mapper, configured by `LdapMapper`.
#[derive(Debug, Clone, Copy, Default)]
pub struct BuiltIn;

impl MapperKind for BuiltIn {
    fn mapper(&self, component: &Component) -> FederationResult<Box<dyn EntryMapper>> {
        let mapper = component.config.ldap_mapper().ok_or_else(|| {
            FederationError::new(
                FederationErrorKind::Misconfigured,
                format!("{} is no built-in LDAP mapper", component.name),
            )
        })?;
        Ok(match mapper.clone() {
            LdapMapper::Attribute {
                attribute,
                ldap_attribute,
            } => Box::new(AttributeMapper {
                attribute: attribute.as_str().to_owned(),
                ldap_attribute: ldap_attribute.as_str().to_owned(),
            }),
            LdapMapper::FullName { ldap_attribute } => Box::new(FullNameMapper {
                ldap_attribute: ldap_attribute.as_str().to_owned(),
            }),
            LdapMapper::HardcodedAttribute { attribute, value } => {
                Box::new(HardcodedAttributeMapper {
                    attribute: attribute.as_str().to_owned(),
                    value,
                })
            }
            LdapMapper::HardcodedRole { role } => Box::new(HardcodedRoleMapper(role)),
            LdapMapper::HardcodedGroup { group } => Box::new(HardcodedGroupMapper(group)),
            LdapMapper::Membership(membership) => Box::new(MembershipMapper::from(*membership)),
            LdapMapper::AccountControl => Box::new(AccountControlMapper),
        })
    }
}

/// A user attribute with the values of an LDAP attribute.
struct AttributeMapper {
    attribute: String,
    ldap_attribute: String,
}

impl EntryMapper for AttributeMapper {
    fn attributes(&self) -> Vec<String> {
        vec![self.ldap_attribute.clone()]
    }

    fn search_attribute(&self, user_attribute: &str) -> Option<String> {
        (user_attribute == self.attribute).then(|| self.ldap_attribute.clone())
    }

    fn sets(&self) -> Vec<String> {
        vec![self.attribute.clone()]
    }

    fn map(&self, entry: &Entry, user: FederatedUser) -> FederatedUser {
        user.with_attribute(
            self.attribute.clone(),
            entry.values(&self.ldap_attribute).to_vec(),
        )
    }
}

/// The first and last name split from a full name at its last space.
struct FullNameMapper {
    ldap_attribute: String,
}

impl EntryMapper for FullNameMapper {
    fn attributes(&self) -> Vec<String> {
        vec![self.ldap_attribute.clone()]
    }

    fn sets(&self) -> Vec<String> {
        vec![
            attribute::FIRST_NAME.to_owned(),
            attribute::LAST_NAME.to_owned(),
        ]
    }

    fn map(&self, entry: &Entry, user: FederatedUser) -> FederatedUser {
        match entry
            .first(&self.ldap_attribute)
            .map(str::trim)
            .filter(|name| !name.is_empty())
        {
            Some(name) => match name.rsplit_once(FULL_NAME_SEPARATOR) {
                Some((first, last)) => user
                    .with_attribute(attribute::FIRST_NAME, vec![first.trim_end().to_owned()])
                    .with_attribute(attribute::LAST_NAME, vec![last.to_owned()]),
                None => user.with_attribute(attribute::LAST_NAME, vec![name.to_owned()]),
            },
            None => user,
        }
    }
}

/// A user attribute with the same value for every user.
struct HardcodedAttributeMapper {
    attribute: String,
    value: String,
}

impl EntryMapper for HardcodedAttributeMapper {
    fn sets(&self) -> Vec<String> {
        vec![self.attribute.clone()]
    }

    fn map(&self, _: &Entry, user: FederatedUser) -> FederatedUser {
        user.with_attribute(self.attribute.clone(), vec![self.value.clone()])
    }
}

/// Active Directory's account controls: a disabled account disables its user; an entry
/// without readable flags leaves the user as they are.
struct AccountControlMapper;

impl EntryMapper for AccountControlMapper {
    fn attributes(&self) -> Vec<String> {
        vec![user::ACCOUNT_CONTROL.to_owned()]
    }

    fn map(&self, entry: &Entry, found: FederatedUser) -> FederatedUser {
        match entry
            .first(user::ACCOUNT_CONTROL)
            .and_then(|flags| flags.trim().parse::<i64>().ok())
        {
            Some(flags) => found.with_enabled(flags & user::ACCOUNT_DISABLED == 0),
            None => found,
        }
    }
}

/// A role every user has.
struct HardcodedRoleMapper(RoleId);

impl EntryMapper for HardcodedRoleMapper {
    fn map(&self, _: &Entry, user: FederatedUser) -> FederatedUser {
        user.with_role(self.0)
    }
}

/// A group every user is a member of.
struct HardcodedGroupMapper(GroupId);

impl EntryMapper for HardcodedGroupMapper {
    fn map(&self, _: &Entry, user: FederatedUser) -> FederatedUser {
        user.with_group(self.0)
    }
}

#[cfg(test)]
mod tests {
    use kc_model::{
        AttributeName, ComponentId, LdapAttribute, LdapDn, RealmId, TenantContext, TenantId,
    };

    use super::*;

    fn configured(mapper: LdapMapper) -> Box<dyn EntryMapper> {
        let realm = TenantContext::new(TenantId::generate()).realm(RealmId::generate());
        BuiltIn
            .mapper(&Component::new(
                ComponentId::generate(),
                realm,
                "mapper",
                mapper,
            ))
            .unwrap()
    }

    fn entry(attributes: &[(&str, &[&str])]) -> Entry {
        Entry::new(
            LdapDn::parse("uid=jane,dc=example").unwrap(),
            attributes.iter().map(|(name, values)| {
                (
                    (*name).to_owned(),
                    values.iter().map(|value| (*value).to_owned()).collect(),
                )
            }),
            [],
        )
    }

    fn mapped(mapper: LdapMapper, entry: &Entry) -> FederatedUser {
        configured(mapper).map(entry, FederatedUser::new("1", "jane".parse().unwrap()))
    }

    fn full_name() -> LdapMapper {
        LdapMapper::FullName {
            ldap_attribute: LdapAttribute::parse("cn").unwrap(),
        }
    }

    #[test]
    fn attributes_take_every_value_of_their_ldap_attribute() {
        let mapper = LdapMapper::Attribute {
            attribute: AttributeName::parse("phone").unwrap(),
            ldap_attribute: LdapAttribute::parse("telephoneNumber").unwrap(),
        };
        let found = mapped(mapper.clone(), &entry(&[("telephonenumber", &["1", "2"])]));
        assert_eq!(found.attributes["phone"], ["1", "2"]);
        assert_eq!(
            mapped(mapper.clone(), &entry(&[])).attributes["phone"],
            Vec::<String>::new(),
            "a missing LDAP attribute clears the user attribute"
        );
        let configured = configured(mapper);
        assert_eq!(configured.attributes(), ["telephoneNumber"]);
        assert_eq!(
            configured.search_attribute("phone").as_deref(),
            Some("telephoneNumber")
        );
        assert_eq!(configured.search_attribute("email"), None);
    }

    #[test]
    fn full_names_split_at_their_last_space() {
        let names = |cn: &[&str]| {
            let found = mapped(full_name(), &entry(&[("cn", cn)]));
            (
                found.attributes.get(attribute::FIRST_NAME).cloned(),
                found.attributes.get(attribute::LAST_NAME).cloned(),
            )
        };
        assert_eq!(
            names(&["Mary Jane Watson"]),
            (
                Some(vec!["Mary Jane".to_owned()]),
                Some(vec!["Watson".to_owned()])
            )
        );
        assert_eq!(names(&["Cher"]), (None, Some(vec!["Cher".to_owned()])));
        assert_eq!(names(&["  "]), (None, None));
        assert_eq!(names(&[]), (None, None));
    }

    #[test]
    fn hardcoded_mappers_ignore_the_entry() {
        let role = RoleId::generate();
        let group = GroupId::generate();
        let found = [
            LdapMapper::HardcodedAttribute {
                attribute: AttributeName::parse("locale").unwrap(),
                value: "pl".to_owned(),
            },
            LdapMapper::HardcodedRole { role },
            LdapMapper::HardcodedGroup { group },
        ]
        .into_iter()
        .map(configured)
        .fold(
            FederatedUser::new("1", "jane".parse().unwrap()),
            |user, mapper| mapper.map(&entry(&[]), user),
        );
        assert_eq!(found.attributes["locale"], ["pl"]);
        assert!(found.roles.contains(&role.into()));
        assert!(found.groups.contains(&group.into()));
    }

    #[test]
    fn disabled_active_directory_accounts_disable_their_users() {
        let enabled = |flags: &[&str]| {
            mapped(
                LdapMapper::AccountControl,
                &entry(&[("userAccountControl", flags)]),
            )
            .enabled
        };
        assert_eq!(enabled(&["512"]), Some(true));
        assert_eq!(enabled(&["514"]), Some(false));
        assert_eq!(enabled(&["66050"]), Some(false));
        assert_eq!(enabled(&["garbage"]), None);
        assert_eq!(enabled(&[]), None);
    }
}
