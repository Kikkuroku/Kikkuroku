use std::collections::BTreeSet;

use kc_federation::{FederatedUser, FederationError, FederationErrorKind, FederationResult};
use kc_model::vocabulary::attribute;
use kc_model::vocabulary::required_action::UPDATE_PASSWORD;
use kc_model::{Component, GroupId, LdapMapper, RoleId, User};

use super::membership::MembershipMapper;
use super::{EntryMapper, MapperKind};
use crate::directory::Change;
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
            LdapMapper::HardcodedLdapAttribute {
                ldap_attribute,
                value,
            } => Box::new(HardcodedLdapAttributeMapper {
                attribute: ldap_attribute.as_str().to_owned(),
                value,
            }),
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

    fn writes(&self) -> Vec<String> {
        vec![self.attribute.clone()]
    }

    fn written(&self, entry: &Entry, user: &User) -> Vec<Change> {
        let values = user_values(user, &self.attribute);
        let current: BTreeSet<&str> = entry
            .values(&self.ldap_attribute)
            .iter()
            .map(String::as_str)
            .collect();
        if values.iter().map(String::as_str).collect::<BTreeSet<_>>() == current {
            Vec::new()
        } else {
            vec![Change::replace(self.ldap_attribute.clone(), values)]
        }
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

    fn writes(&self) -> Vec<String> {
        self.sets()
    }

    /// The full name is the first and last name joined by a space; an empty one is not
    /// written.
    fn written(&self, entry: &Entry, user: &User) -> Vec<Change> {
        let name = [user.first_name.as_deref(), user.last_name.as_deref()]
            .into_iter()
            .flatten()
            .filter(|part| !part.is_empty())
            .collect::<Vec<_>>()
            .join(&FULL_NAME_SEPARATOR.to_string());
        if name.is_empty() || entry.first(&self.ldap_attribute) == Some(name.as_str()) {
            Vec::new()
        } else {
            vec![Change::replace(self.ldap_attribute.clone(), [name])]
        }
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

/// An LDAP attribute every user entry holds a value in.
struct HardcodedLdapAttributeMapper {
    attribute: String,
    value: String,
}

impl EntryMapper for HardcodedLdapAttributeMapper {
    fn attributes(&self) -> Vec<String> {
        vec![self.attribute.clone()]
    }

    /// The value, where the entry holds none in the attribute; a value the directory has is
    /// kept.
    fn written(&self, entry: &Entry, _: &User) -> Vec<Change> {
        if entry.values(&self.attribute).is_empty() && entry.binary(&self.attribute).is_empty() {
            vec![Change::replace(
                self.attribute.clone(),
                [self.value.clone()],
            )]
        } else {
            Vec::new()
        }
    }

    fn map(&self, _: &Entry, user: FederatedUser) -> FederatedUser {
        user
    }
}

/// Active Directory's account controls: a disabled account disables its user, and a password
/// to be changed at the next sign-in (`pwdLastSet` of `0`, or an expired one) asks the user for a
/// new one; an entry without readable values leaves the user as they are.
struct AccountControlMapper;

impl EntryMapper for AccountControlMapper {
    fn attributes(&self) -> Vec<String> {
        vec![
            user::ACCOUNT_CONTROL.to_owned(),
            user::PASSWORD_LAST_SET.to_owned(),
        ]
    }

    /// Sets or clears the disabled flag as the user is enabled, and asks for a new password at
    /// the next sign-in as long as the user has `update-password` among their required actions;
    /// an account that may have no password is not asked for one. Values that do not read are
    /// left alone.
    fn written(&self, entry: &Entry, found: &User) -> Vec<Change> {
        let flags = account_flags(entry);
        let enabled = flags
            .map(|flags| {
                if found.enabled {
                    flags & !user::ACCOUNT_DISABLED
                } else {
                    flags | user::ACCOUNT_DISABLED
                }
            })
            .filter(|wanted| Some(*wanted) != flags)
            .map(|wanted| Change::replace(user::ACCOUNT_CONTROL, [wanted.to_string()]));
        let required = found
            .required_actions
            .iter()
            .any(|action| action.as_str() == UPDATE_PASSWORD);
        let established =
            flags.is_some_and(|flags| flags != 0 && flags & user::PASSWORD_NOT_REQUIRED == 0);
        let last_set = password_last_set(entry)
            .map(|last_set| last_set == user::PASSWORD_CHANGE_REQUIRED)
            .and_then(|pending| match (required, pending) {
                (true, false) => Some(user::PASSWORD_CHANGE_REQUIRED),
                (false, true) if established => Some(user::PASSWORD_SET_NOW),
                _ => None,
            })
            .map(|value| Change::replace(user::PASSWORD_LAST_SET, [value.to_string()]));
        enabled.into_iter().chain(last_set).collect()
    }

    /// Requires a password of the account from now on, the password no longer expired, and
    /// makes the new one count from now.
    fn password_set(&self, entry: &Entry) -> Vec<Change> {
        let flags = account_flags(entry)
            .map(|flags| {
                (
                    flags,
                    flags & !(user::PASSWORD_NOT_REQUIRED | user::PASSWORD_EXPIRED),
                )
            })
            .filter(|(flags, wanted)| flags != wanted)
            .map(|(_, wanted)| Change::replace(user::ACCOUNT_CONTROL, [wanted.to_string()]));
        let last_set = password_last_set(entry)
            .filter(|last_set| *last_set == user::PASSWORD_CHANGE_REQUIRED)
            .map(|_| {
                Change::replace(
                    user::PASSWORD_LAST_SET,
                    [user::PASSWORD_SET_NOW.to_string()],
                )
            });
        flags.into_iter().chain(last_set).collect()
    }

    fn map(&self, entry: &Entry, found: FederatedUser) -> FederatedUser {
        let flags = account_flags(entry);
        let found = match flags {
            Some(flags) => found.with_enabled(flags & user::ACCOUNT_DISABLED == 0),
            None => found,
        };
        match password_last_set(entry) {
            Some(last_set) => found.with_password_change(
                last_set == user::PASSWORD_CHANGE_REQUIRED
                    || flags.is_some_and(|flags| flags & user::PASSWORD_EXPIRED != 0),
            ),
            None => found,
        }
    }
}

fn account_flags(entry: &Entry) -> Option<i64> {
    entry
        .first(user::ACCOUNT_CONTROL)
        .and_then(|flags| flags.trim().parse().ok())
}

fn password_last_set(entry: &Entry) -> Option<i64> {
    entry
        .first(user::PASSWORD_LAST_SET)
        .and_then(|last_set| last_set.trim().parse().ok())
}

/// The values of the user attribute `name` of `user`: the username, e-mail and names from their
/// fields, the others from their attributes.
fn user_values(user: &User, name: &str) -> Vec<String> {
    match name {
        attribute::USERNAME => vec![user.username.to_string()],
        attribute::EMAIL => user
            .email_address()
            .map(ToString::to_string)
            .into_iter()
            .collect(),
        attribute::FIRST_NAME => user.first_name.iter().cloned().collect(),
        attribute::LAST_NAME => user.last_name.iter().cloned().collect(),
        _ => user.attributes.get(name).cloned().unwrap_or_default(),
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

    use crate::directory::Change;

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

    #[test]
    fn mappers_write_back_what_changed() {
        let user = User::new(
            kc_model::UserId::generate(),
            TenantContext::new(TenantId::generate()).realm(RealmId::generate()),
            "jane".parse().unwrap(),
            kc_model::Timestamp::now(),
        )
        .with_email("jane@example.org".parse().unwrap(), true)
        .with_name("Mary Jane", "Watson");
        let current = entry(&[
            ("mail", &["jane@example.org"]),
            ("cn", &["Jane Watson"]),
            ("userAccountControl", &["512"]),
        ]);
        let email = configured(LdapMapper::Attribute {
            attribute: AttributeName::parse(attribute::EMAIL).unwrap(),
            ldap_attribute: LdapAttribute::parse("mail").unwrap(),
        });
        assert_eq!(email.writes(), [attribute::EMAIL]);
        assert_eq!(email.written(&current, &user), Vec::new(), "unchanged");
        let moved = User {
            email: None,
            ..user.clone()
        };
        assert_eq!(
            email.written(&current, &moved),
            [Change::Replace {
                attribute: "mail".to_owned(),
                values: Vec::new(),
            }]
        );
        assert_eq!(
            configured(full_name()).written(&current, &user),
            [Change::replace("cn", ["Mary Jane Watson".to_owned()])]
        );
        let disabled = User {
            enabled: false,
            ..user.clone()
        };
        let controls = configured(LdapMapper::AccountControl);
        assert_eq!(
            controls.written(&current, &disabled),
            [Change::replace("userAccountControl", ["514".to_owned()])]
        );
        assert_eq!(controls.written(&current, &user), Vec::new());
    }

    #[test]
    fn active_directory_passwords_to_change_follow_update_password() {
        let controls = configured(LdapMapper::AccountControl);
        let account = |flags: &str, last_set: &str| {
            entry(&[
                ("userAccountControl", &[flags]),
                ("pwdLastSet", &[last_set]),
            ])
        };
        let change = |entry: &Entry| {
            controls
                .map(entry, FederatedUser::new("1", "jane".parse().unwrap()))
                .password_change
        };
        assert_eq!(change(&account("512", "0")), Some(true));
        assert_eq!(
            change(&account("8389120", "133500000000000000")),
            Some(true)
        );
        assert_eq!(change(&account("512", "133500000000000000")), Some(false));
        assert_eq!(change(&entry(&[("userAccountControl", &["512"])])), None);

        let user = User::new(
            kc_model::UserId::generate(),
            TenantContext::new(TenantId::generate()).realm(RealmId::generate()),
            "jane".parse().unwrap(),
            kc_model::Timestamp::now(),
        );
        let asked = User {
            required_actions: [kc_model::Alias::parse(UPDATE_PASSWORD).unwrap()].into(),
            ..user.clone()
        };
        let set = account("512", "133500000000000000");
        let pending = account("512", "0");
        assert_eq!(
            controls.written(&set, &asked),
            [Change::replace("pwdLastSet", ["0".to_owned()])]
        );
        assert_eq!(controls.written(&pending, &asked), Vec::new());
        assert_eq!(
            controls.written(&pending, &user),
            [Change::replace("pwdLastSet", ["-1".to_owned()])]
        );
        assert_eq!(
            controls.written(&account("544", "0"), &user),
            Vec::new(),
            "a new account without a password is left to get one"
        );

        assert_eq!(
            controls.password_set(&account("544", "0")),
            [
                Change::replace("userAccountControl", ["512".to_owned()]),
                Change::replace("pwdLastSet", ["-1".to_owned()]),
            ]
        );
        assert_eq!(controls.password_set(&set), Vec::new());
    }

    #[test]
    fn hardcoded_ldap_attributes_fill_in_entries_lacking_them() {
        let managed = configured(LdapMapper::HardcodedLdapAttribute {
            ldap_attribute: LdapAttribute::parse("description").unwrap(),
            value: "managed".to_owned(),
        });
        let user = User::new(
            kc_model::UserId::generate(),
            TenantContext::new(TenantId::generate()).realm(RealmId::generate()),
            "jane".parse().unwrap(),
            kc_model::Timestamp::now(),
        );
        assert_eq!(
            managed.written(&entry(&[]), &user),
            [Change::replace("description", ["managed".to_owned()])]
        );
        assert_eq!(
            managed.written(&entry(&[("description", &["kept"])]), &user),
            Vec::new()
        );
        let found = FederatedUser::new("1", "jane".parse().unwrap());
        assert_eq!(managed.map(&entry(&[]), found.clone()), found);
    }
}
