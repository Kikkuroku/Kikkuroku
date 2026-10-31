use std::collections::BTreeSet;

use kc_federation::{FederatedUser, GroupRef, RoleRef};
use kc_model::{
    GroupEntries, GroupMember, LdapMembership, LdapScope, MembershipSource, MembershipTarget,
    NameRule, Nesting, Selection,
};
use regex::Regex;

use super::{EntryMapper, RelatedSearch};
use crate::directory::Scope;
use crate::dn::first_value_of;
use crate::entry::Entry;
use crate::filter::Filter;
use crate::vocabulary::{IN_CHAIN, user};

/// The membership mapper, its rules compiled.
pub(super) struct MembershipMapper {
    source: MembershipSource,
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
            source: membership.source,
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

/// The names of the groups the `attribute` of `entry` lists, by `name_attribute` of their
/// distinguished names.
fn listed_names(entry: &Entry, attribute: &str, name_attribute: &str) -> Vec<String> {
    if entry.is_ranged(attribute) {
        tracing::warn!(
            entry = %entry.dn,
            attribute = %attribute,
            "the directory sent the memberships in ranges; those past the first are not read"
        );
    }
    entry
        .values(attribute)
        .iter()
        .filter_map(|value| {
            let name = first_value_of(value, name_attribute);
            if name.is_none() {
                tracing::warn!(
                    entry = %entry.dn,
                    membership = %value,
                    attribute = %name_attribute,
                    "a membership without the group name attribute in its first relative name"
                );
            }
            name
        })
        .collect()
}

/// The search for the group entries naming the user of `entry`; none when the entry lacks
/// the value groups name it by.
fn group_search(groups: &GroupEntries, entry: &Entry) -> Option<RelatedSearch> {
    let member = match &groups.member {
        GroupMember::Dn => entry.dn.to_string(),
        GroupMember::Attribute { attribute } => entry.first(attribute.as_str())?.to_owned(),
    };
    let attribute = groups.member_attribute.as_str().to_owned();
    let naming = match groups.nesting {
        Nesting::Direct => Filter::equals(attribute, member),
        Nesting::Transitive => Filter::Extensible {
            attribute,
            rule: IN_CHAIN.to_owned(),
            value: member,
        },
    };
    Some(RelatedSearch {
        base: groups.dn.clone(),
        scope: match groups.scope {
            LdapScope::OneLevel => Scope::OneLevel,
            LdapScope::Subtree => Scope::Subtree,
        },
        filter: Filter::And(
            groups
                .object_classes
                .iter()
                .map(|class| Filter::equals(user::OBJECT_CLASS, class.as_str()))
                .chain([naming])
                .collect(),
        ),
        attributes: vec![groups.name_attribute.as_str().to_owned()],
    })
}

impl MembershipMapper {
    /// The names of the user's groups, sorted, each once: listed in `entry`, or the names of
    /// the `related` group entries.
    fn group_names(&self, entry: &Entry, related: &[Entry]) -> Vec<String> {
        let mut names: Vec<String> = match &self.source {
            MembershipSource::UserAttribute {
                attribute,
                name_attribute,
            } => listed_names(entry, attribute.as_str(), name_attribute.as_str()),
            MembershipSource::GroupEntries(groups) => related
                .iter()
                .filter_map(|group| group.first(groups.name_attribute.as_str()))
                .map(str::to_owned)
                .collect(),
        };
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
        chosen
            .into_iter()
            .fold(
                (Vec::new(), BTreeSet::new()),
                |(mut unique, mut seen), target| {
                    if seen.insert(target.clone()) {
                        unique.push(target);
                    }
                    (unique, seen)
                },
            )
            .0
    }
}

impl EntryMapper for MembershipMapper {
    fn attributes(&self) -> Vec<String> {
        match &self.source {
            MembershipSource::UserAttribute { attribute, .. } => {
                vec![attribute.as_str().to_owned()]
            }
            MembershipSource::GroupEntries(groups) => match &groups.member {
                GroupMember::Dn => Vec::new(),
                GroupMember::Attribute { attribute } => vec![attribute.as_str().to_owned()],
            },
        }
    }

    fn related(&self, entry: &Entry) -> Option<RelatedSearch> {
        match &self.source {
            MembershipSource::UserAttribute { .. } => None,
            MembershipSource::GroupEntries(groups) => group_search(groups, entry),
        }
    }

    fn sets(&self) -> Vec<String> {
        match &self.target {
            MembershipTarget::Attribute { attribute } => vec![attribute.as_str().to_owned()],
            _ => Vec::new(),
        }
    }

    fn map(&self, entry: &Entry, user: FederatedUser) -> FederatedUser {
        self.map_related(entry, &[], user)
    }

    fn map_related(&self, entry: &Entry, related: &[Entry], user: FederatedUser) -> FederatedUser {
        let selected = self.selected(&self.group_names(entry, related));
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
            source: MembershipSource::UserAttribute {
                attribute: LdapAttribute::parse("memberOf").unwrap(),
                name_attribute: LdapAttribute::parse("cn").unwrap(),
            },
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

    #[test]
    fn transitive_group_searches_use_the_in_chain_rule() {
        let groups = GroupEntries {
            dn: kc_model::LdapDn::parse("ou=groups,dc=example").unwrap(),
            scope: LdapScope::Subtree,
            object_classes: vec![LdapAttribute::parse("group").unwrap()],
            member_attribute: LdapAttribute::parse("member").unwrap(),
            member: GroupMember::Dn,
            name_attribute: LdapAttribute::parse("cn").unwrap(),
            nesting: Nesting::Transitive,
        };
        let jane = Entry::new(
            LdapDn::parse("cn=Jane,ou=people,dc=example").unwrap(),
            [],
            [],
        );
        let search = group_search(&groups, &jane).unwrap();
        assert_eq!(
            search.filter.to_string(),
            "(&(objectClass=group)(member:1.2.840.113556.1.4.1941:=cn=Jane,ou=people,dc=example))"
        );
        assert_eq!(search.attributes, ["cn"]);
        let by_uid = GroupEntries {
            member: GroupMember::Attribute {
                attribute: LdapAttribute::parse("uid").unwrap(),
            },
            nesting: Nesting::Direct,
            ..groups
        };
        assert_eq!(
            group_search(&by_uid, &jane),
            None,
            "an entry without the uid"
        );
    }
}
