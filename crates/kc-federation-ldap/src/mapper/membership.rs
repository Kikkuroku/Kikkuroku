use std::collections::BTreeSet;

use kc_federation::{FederatedUser, GrantChange, GrantRef, GroupRef, RoleRef};
use kc_model::vocabulary::separator::GROUP_PATH;
use kc_model::{
    GroupEntries, GroupMember, LdapDn, LdapMembership, LdapScope, MembershipEdits,
    MembershipSource, MembershipTarget, NameRule, Nesting, Selection,
};
use regex::Regex;

use super::{EntryMapper, RelatedSearch, RelatedWrite};
use crate::below::name_below;
use crate::directory::{Change, Scope};
use crate::entry::Entry;
use crate::filter::Filter;
use crate::vocabulary::{IN_CHAIN, NO_ATTRIBUTES, user};

/// The membership mapper, its rules compiled.
pub(super) struct MembershipMapper {
    source: MembershipSource,
    rules: Vec<Rule>,
    target: MembershipTarget,
    selection: Selection,
    edits: MembershipEdits,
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
            edits: membership.edits,
        }
    }
}

/// The names of the groups below `base` the `attribute` of `entry` lists, by `name_attribute`
/// of their distinguished names; none without a base.
fn listed_names(
    entry: &Entry,
    attribute: &str,
    name_attribute: &str,
    (base, scope): (Option<&LdapDn>, LdapScope),
) -> Vec<String> {
    let Some(base) = base else {
        tracing::warn!(
            entry = %entry.dn,
            attribute = %attribute,
            "a membership mapper without a groups base names no group"
        );
        return Vec::new();
    };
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
            let name = name_below(value, name_attribute, base, scope);
            if name.is_none() {
                tracing::debug!(
                    entry = %entry.dn,
                    membership = %value,
                    attribute = %name_attribute,
                    "a membership outside the groups base, or without the group name attribute"
                );
            }
            name
        })
        .collect()
}

/// The value groups name the user of `entry` by; none when the entry lacks it.
fn member_value(groups: &GroupEntries, entry: &Entry) -> Option<String> {
    match &groups.member {
        GroupMember::Dn => Some(entry.dn.to_string()),
        GroupMember::Attribute { attribute } => entry.first(attribute.as_str()).map(str::to_owned),
    }
}

/// The search for the group entries of the `groups` setting that also meet `condition`.
fn groups_where(
    groups: &GroupEntries,
    condition: Filter,
    attributes: Vec<String>,
) -> RelatedSearch {
    RelatedSearch {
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
                .chain([condition])
                .collect(),
        ),
        attributes,
    }
}

/// Whether the group paths `left` and `right` name the same group, leading and doubled
/// separators aside.
fn same_path(left: &str, right: &str) -> bool {
    let levels = |path: &str| {
        path.split(GROUP_PATH)
            .filter(|level| !level.is_empty())
            .map(str::to_owned)
            .collect::<Vec<_>>()
    };
    levels(left) == levels(right)
}

/// The search for the group entries naming the user of `entry`; none when the entry lacks
/// the value groups name it by.
fn group_search(groups: &GroupEntries, entry: &Entry) -> Option<RelatedSearch> {
    let member = member_value(groups, entry)?;
    let attribute = groups.member_attribute.as_str().to_owned();
    let naming = match groups.nesting {
        Nesting::Direct => Filter::equals(attribute, member),
        Nesting::Transitive => Filter::Extensible {
            attribute,
            rule: IN_CHAIN.to_owned(),
            value: member,
        },
    };
    Some(groups_where(
        groups,
        naming,
        vec![groups.name_attribute.as_str().to_owned()],
    ))
}

impl MembershipMapper {
    /// What the rules translate `grant` from: the realm role, client role or group of this
    /// mapper's target, by name or path.
    fn translated_from<'a>(&self, grant: &'a GrantRef) -> Option<Translated<'a>> {
        match (&self.target, grant) {
            (MembershipTarget::RealmRole, GrantRef::Role(RoleRef::Realm(role))) => {
                Some(Translated::Name(role))
            }
            (
                MembershipTarget::ClientRole { client },
                GrantRef::Role(RoleRef::Client {
                    client: granted,
                    role,
                }),
            ) if granted == client => Some(Translated::Name(role)),
            (MembershipTarget::Group, GrantRef::Group(GroupRef::Path(path))) => {
                Some(Translated::Path(path))
            }
            _ => None,
        }
    }

    /// The directory group names exact rules translate to `translated`, in rule order.
    fn names_of(&self, translated: Translated<'_>) -> Vec<&str> {
        self.rules
            .iter()
            .filter_map(|rule| match rule {
                Rule::Exact { name, target } if translated.is(target) => Some(name.as_str()),
                _ => None,
            })
            .collect()
    }

    /// The names of the user's groups, sorted, each once: listed in `entry`, or the names of
    /// the `related` group entries.
    fn group_names(&self, entry: &Entry, related: &[Entry]) -> Vec<String> {
        let mut names: Vec<String> = match &self.source {
            MembershipSource::UserAttribute {
                attribute,
                name_attribute,
                groups_dn,
                groups_scope,
            } => listed_names(
                entry,
                attribute.as_str(),
                name_attribute.as_str(),
                (groups_dn.as_ref(), *groups_scope),
            ),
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

/// A role or group a membership rule may translate to.
#[derive(Clone, Copy)]
enum Translated<'a> {
    Name(&'a str),
    Path(&'a str),
}

impl Translated<'_> {
    /// Whether a rule translating to `target` translates to this.
    fn is(self, target: &str) -> bool {
        match self {
            Self::Name(name) => name == target,
            Self::Path(path) => same_path(path, target),
        }
    }
}

impl EntryMapper for MembershipMapper {
    /// Adds the user to the directory group of the first exact rule translating to a granted
    /// role or group, and removes them from those of every such rule when it is revoked;
    /// nothing unless the mapper's edits go to the directory and it reads group entries.
    fn grant_writes(&self, entry: &Entry, change: &GrantChange) -> Vec<RelatedWrite> {
        let MembershipSource::GroupEntries(groups) = &self.source else {
            return Vec::new();
        };
        if self.edits != MembershipEdits::Directory {
            return Vec::new();
        }
        let (Some(translated), Some(member)) = (
            self.translated_from(change.grant()),
            member_value(groups, entry),
        ) else {
            return Vec::new();
        };
        let names = self.names_of(translated);
        let attribute = groups.member_attribute.as_str();
        let naming = Filter::equals(attribute, member.clone());
        let (names, condition, write) = match change {
            GrantChange::Grant(_) => (
                names.into_iter().take(1).collect::<Vec<_>>(),
                Filter::Not(Box::new(naming)),
                Change::Add {
                    attribute: attribute.to_owned(),
                    values: vec![member.into_bytes()],
                },
            ),
            GrantChange::Revoke(_) => (
                names,
                naming,
                Change::Remove {
                    attribute: attribute.to_owned(),
                    values: vec![member.into_bytes()],
                },
            ),
        };
        names
            .into_iter()
            .map(|name| RelatedWrite {
                search: groups_where(
                    groups,
                    Filter::And(vec![
                        Filter::equals(groups.name_attribute.as_str(), name),
                        condition.clone(),
                    ]),
                    vec![NO_ATTRIBUTES.to_owned()],
                ),
                change: write.clone(),
            })
            .collect()
    }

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
            source: member_of_below(Some(GROUPS), LdapScope::Subtree),
            rules,
            target,
            selection,
            edits: MembershipEdits::Realm,
        })
    }

    fn member_of_below(base: Option<&str>, scope: LdapScope) -> MembershipSource {
        MembershipSource::UserAttribute {
            attribute: LdapAttribute::parse("memberOf").unwrap(),
            name_attribute: LdapAttribute::parse("cn").unwrap(),
            groups_dn: base.map(|base| LdapDn::parse(base).unwrap()),
            groups_scope: scope,
        }
    }

    /// The realm roles a mapper reading `source` grants the user whose `memberOf` lists
    /// `listed`, every group named `APP_Admin_GS` translating to `admin`.
    fn admin_roles(source: MembershipSource, listed: &[&str]) -> Vec<String> {
        let mapper = MembershipMapper::from(LdapMembership {
            source,
            rules: vec![exact("APP_Admin_GS", "admin")],
            target: MembershipTarget::RealmRole,
            selection: Selection::All,
            edits: MembershipEdits::Realm,
        });
        let entry = Entry::new(
            LdapDn::parse("cn=jane,dc=example,dc=org").unwrap(),
            [(
                "memberOf".to_owned(),
                listed.iter().map(|group| (*group).to_owned()).collect(),
            )],
            [],
        );
        realm_roles(&mapped(&mapper, &entry))
    }

    #[test]
    fn only_groups_below_the_base_grant_anything() {
        let below = || member_of_below(Some(GROUPS), LdapScope::Subtree);
        let inside = format!("CN=APP_Admin_GS,{GROUPS}");
        assert_eq!(admin_roles(below(), &[&inside]), ["admin"]);
        for elsewhere in [
            "CN=APP_Admin_GS,OU=Sandbox,DC=example,DC=org",
            "CN=APP_Admin_GS,DC=example,DC=org",
            "CN=APP_Admin_GS",
            "APP_Admin_GS",
            r"CN=APP_Admin_GS\,ou=groups,dc=example,dc=org",
        ] {
            assert!(admin_roles(below(), &[elsewhere]).is_empty(), "{elsewhere}");
        }
        let nested = format!("CN=APP_Admin_GS,OU=Nested,{GROUPS}");
        assert_eq!(admin_roles(below(), &[&nested]), ["admin"]);
        assert_eq!(
            admin_roles(
                member_of_below(Some(GROUPS), LdapScope::OneLevel),
                &[&nested]
            ),
            Vec::<String>::new()
        );
        assert!(
            admin_roles(member_of_below(None, LdapScope::Subtree), &[&inside]).is_empty(),
            "a mapper stored without a base names no group"
        );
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
