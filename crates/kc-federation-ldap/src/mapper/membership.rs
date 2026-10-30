use kc_federation::{FederatedUser, GroupRef, RoleRef};
use kc_model::{LdapMembership, MembershipTarget, NameRule, Selection};
use regex::Regex;

use super::EntryMapper;
use crate::dn::first_value_of;
use crate::entry::Entry;

/// The membership mapper, its rules compiled.
pub(super) struct MembershipMapper {
    membership_attribute: String,
    name_attribute: String,
    rules: Vec<Rule>,
    target: MembershipTarget,
    selection: Selection,
}

enum Rule {
    Exact { name: String, target: String },
    Pattern { regex: Regex, template: String },
}

impl Rule {
    /// What `name` translates to by this rule; none when the rule does not match it or
    /// translates it to nothing.
    fn translate(&self, name: &str) -> Option<String> {
        let translated = match self {
            Self::Exact {
                name: exact,
                target,
            } => (exact == name).then(|| target.clone()),
            Self::Pattern { regex, template } => regex.captures(name).map(|captures| {
                let mut expanded = String::new();
                captures.expand(template, &mut expanded);
                expanded
            }),
        };
        translated.filter(|target| !target.is_empty())
    }
}

impl From<LdapMembership> for MembershipMapper {
    fn from(membership: LdapMembership) -> Self {
        Self {
            membership_attribute: membership.membership_attribute.as_str().to_owned(),
            name_attribute: membership.name_attribute.as_str().to_owned(),
            rules: membership
                .rules
                .into_iter()
                .map(|rule| match rule {
                    NameRule::Exact { name, target } => Rule::Exact { name, target },
                    NameRule::Pattern { pattern, template } => Rule::Pattern {
                        regex: pattern.regex().clone(),
                        template,
                    },
                })
                .collect(),
            target: membership.target,
            selection: membership.selection,
        }
    }
}

impl MembershipMapper {
    /// The names of the groups `entry` lists, in order.
    fn group_names(&self, entry: &Entry) -> Vec<String> {
        if entry.is_ranged(&self.membership_attribute) {
            tracing::warn!(
                entry = %entry.dn,
                attribute = %self.membership_attribute,
                "the directory sent the memberships in ranges; those past the first are not read"
            );
        }
        let mut names: Vec<String> = entry
            .values(&self.membership_attribute)
            .iter()
            .filter_map(|value| {
                let name = first_value_of(value, &self.name_attribute);
                if name.is_none() {
                    tracing::warn!(
                        entry = %entry.dn,
                        membership = %value,
                        attribute = %self.name_attribute,
                        "a membership without the group name attribute in its first relative name"
                    );
                }
                name
            })
            .collect();
        names.sort();
        names.dedup();
        names
    }

    /// The translations of `names` the selection keeps, in order, without repeats.
    fn selected(&self, names: &[String]) -> Vec<String> {
        let translated: Vec<(usize, String)> = names
            .iter()
            .filter_map(|name| {
                self.rules
                    .iter()
                    .enumerate()
                    .find_map(|(index, rule)| rule.translate(name).map(|target| (index, target)))
            })
            .collect();
        let chosen: Vec<String> = match self.selection {
            Selection::All => translated.into_iter().map(|(_, target)| target).collect(),
            Selection::First => translated
                .into_iter()
                .min_by_key(|(index, _)| *index)
                .map(|(_, target)| target)
                .into_iter()
                .collect(),
        };
        chosen.iter().fold(Vec::new(), |unique, target| {
            if unique.contains(target) {
                unique
            } else {
                unique.into_iter().chain([target.clone()]).collect()
            }
        })
    }
}

impl EntryMapper for MembershipMapper {
    fn attributes(&self) -> Vec<String> {
        vec![self.membership_attribute.clone()]
    }

    fn sets(&self) -> Vec<String> {
        match &self.target {
            MembershipTarget::Attribute { attribute } => vec![attribute.as_str().to_owned()],
            _ => Vec::new(),
        }
    }

    fn map(&self, entry: &Entry, user: FederatedUser) -> FederatedUser {
        let selected = self.selected(&self.group_names(entry));
        match &self.target {
            MembershipTarget::RealmRole => selected
                .into_iter()
                .fold(user, |user, role| user.with_role(RoleRef::Realm(role))),
            MembershipTarget::ClientRole { client } => {
                selected.into_iter().fold(user, |user, role| {
                    user.with_role(RoleRef::Client {
                        client: client.clone(),
                        role,
                    })
                })
            }
            MembershipTarget::Group => selected
                .into_iter()
                .fold(user, |user, path| user.with_group(GroupRef::Path(path))),
            MembershipTarget::Attribute { attribute } => {
                user.with_attribute(attribute.as_str(), selected)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use kc_model::{AttributeName, LdapAttribute, LdapDn, NamePattern};

    use super::*;

    const GROUPS: &str = "ou=Groups,dc=example,dc=org";

    fn exact(name: &str, target: &str) -> NameRule {
        NameRule::Exact {
            name: name.to_owned(),
            target: target.to_owned(),
        }
    }

    fn pattern(raw: &str, template: &str) -> NameRule {
        NameRule::Pattern {
            pattern: NamePattern::parse(raw).unwrap(),
            template: template.to_owned(),
        }
    }

    fn mapper(
        rules: Vec<NameRule>,
        target: MembershipTarget,
        selection: Selection,
    ) -> MembershipMapper {
        MembershipMapper::from(LdapMembership {
            membership_attribute: LdapAttribute::parse("memberOf").unwrap(),
            name_attribute: LdapAttribute::parse("cn").unwrap(),
            rules,
            target,
            selection,
        })
    }

    fn member_of(groups: &[&str]) -> Entry {
        Entry::new(
            LdapDn::parse("cn=jane,dc=example,dc=org").unwrap(),
            [(
                "memberOf".to_owned(),
                groups
                    .iter()
                    .map(|group| format!("CN={group},{GROUPS}"))
                    .collect(),
            )],
            [],
        )
    }

    fn mapped(mapper: &MembershipMapper, entry: &Entry) -> FederatedUser {
        mapper.map(entry, FederatedUser::new("1", "jane".parse().unwrap()))
    }

    fn realm_roles(user: &FederatedUser) -> Vec<String> {
        user.roles
            .iter()
            .filter_map(|role| match role {
                RoleRef::Realm(name) => Some(name.clone()),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn names_translate_by_their_first_matching_rule() {
        let mapper = mapper(
            vec![
                exact("APP_KeyUsers_GS", "KeyUser"),
                pattern("APP_(.+)_GS", "$1"),
                pattern(r"APP_(?P<area>\w+?)_(?P<role>.+)_RO", "${area}.${role}"),
                pattern("(A)?B_GS", "${1}"),
            ],
            MembershipTarget::RealmRole,
            Selection::All,
        );
        let user = mapped(
            &mapper,
            &member_of(&[
                "APP_KeyUsers_GS",
                "APP_METERS_A_GS",
                "APP_tracker_Operator_RO",
                "PREFIX_APP_Admin_GS_SUFFIX",
                "B_GS",
                "unrelated",
            ]),
        );
        assert_eq!(
            realm_roles(&user),
            ["KeyUser", "METERS_A", "tracker.Operator"],
            "exact names win over patterns, patterns match whole names, empty translations drop"
        );
    }

    #[test]
    fn the_first_selection_keeps_the_earliest_rule() {
        let rules = vec![
            exact("APP_BusinessAdmin_GS", "/root"),
            exact("APP_meters-a_GS", "/root/metering"),
            exact("APP_DataOperator_GS", "/root/metering/readers"),
        ];
        let domain = AttributeName::parse("domain").unwrap();
        let first = mapper(
            rules.clone(),
            MembershipTarget::Attribute {
                attribute: domain.clone(),
            },
            Selection::First,
        );
        let user = mapped(
            &first,
            &member_of(&["APP_DataOperator_GS", "APP_meters-a_GS"]),
        );
        assert_eq!(user.attributes["domain"], ["/root/metering"]);
        let none = mapped(&first, &member_of(&["unrelated"]));
        assert_eq!(
            none.attributes["domain"],
            Vec::<String>::new(),
            "no translated group clears the attribute"
        );

        let groups = mapper(rules, MembershipTarget::Group, Selection::All);
        let user = mapped(
            &groups,
            &member_of(&["APP_DataOperator_GS", "APP_BusinessAdmin_GS"]),
        );
        assert_eq!(
            user.groups,
            [
                GroupRef::Path("/root".to_owned()),
                GroupRef::Path("/root/metering/readers".to_owned())
            ]
            .into()
        );
    }

    #[test]
    fn client_roles_name_their_client() {
        let mapper = mapper(
            vec![pattern("APP_(.+)_GS", "$1")],
            MembershipTarget::ClientRole {
                client: "app".parse().unwrap(),
            },
            Selection::All,
        );
        let user = mapped(&mapper, &member_of(&["APP_Admin_GS"]));
        assert_eq!(
            user.roles,
            [RoleRef::Client {
                client: "app".parse().unwrap(),
                role: "Admin".to_owned(),
            }]
            .into()
        );
        assert_eq!(mapper.attributes(), ["memberOf"]);
    }
}
