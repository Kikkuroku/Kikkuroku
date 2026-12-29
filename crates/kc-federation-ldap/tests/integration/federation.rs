use std::sync::Arc;

use kc_federation::{
    FederatedUser, FederationErrorKind, FederationProvider, FederationResult, GrantChange,
    GrantRef, GroupRef, Lookup, PasswordCheck, RoleRef, UserFederation,
};
use kc_federation_ldap::{
    Directory, Entry, EntryMapper, Filter, LdapDirectory, LdapMappers, LdapUserFederation,
    MapperKind, Scope, Search,
};
use kc_model::vocabulary::{attribute, component};
use kc_model::{
    Component, ComponentId, CustomComponent, FederationEditMode, GroupEntries, GroupMember,
    LdapAttribute, LdapConnection, LdapDn, LdapFederation, LdapMapper, LdapMembership, LdapScope,
    LdapUrl, LdapUsers, LdapVendor, MembershipEdits, MembershipSource, MembershipTarget,
    NamePattern, NameRule, Nesting, RealmContext, RealmId, RoleId, Selection, TenantContext,
    TenantId, User, UserId,
};

use crate::common::{
    GROUPS, PEOPLE, PERSON_CLASS, Server, USERS, add_group, add_posix_group, email, federation,
    local, person, server,
};

const CLOSED: &str = "ldap://127.0.0.1:1";
/// What the hardcoded LDAP attribute mapper writes to new entries.
const MANAGED: &str = "managed by the realm";
/// The provider id of the extension's mapper.
const SHOUTING: &str = "shouting-name";
const DISPLAY: &str = "display";

fn attribute(name: &str) -> LdapAttribute {
    LdapAttribute::parse(name).unwrap()
}

fn realm() -> RealmContext {
    TenantContext::new(TenantId::generate()).realm(RealmId::generate())
}

fn settings(server: &Server) -> LdapFederation {
    LdapFederation::new(
        server.connection(),
        LdapUsers {
            dn: LdapDn::parse(PEOPLE).unwrap(),
            scope: LdapScope::OneLevel,
            object_classes: vec![attribute(PERSON_CLASS)],
            filter: None,
            username_attribute: attribute("uid"),
            rdn_attribute: attribute("uid"),
            uuid_attribute: attribute("entryUUID"),
        },
    )
}

fn component(id: ComponentId, settings: LdapFederation) -> Component {
    Component::new(id, realm(), "directory", settings)
}

/// The default mappers of `provider`, and the mappers of `extra`.
fn mappers(provider: &Component, extra: Vec<Component>) -> Vec<Component> {
    LdapMapper::defaults(LdapVendor::Other)
        .into_iter()
        .map(|(name, mapper)| {
            Component::new(ComponentId::generate(), realm(), name, mapper).child_of(provider.id)
        })
        .chain(extra)
        .collect()
}

fn kind<T>(result: FederationResult<T>) -> Option<FederationErrorKind> {
    result.err().map(|err| err.kind())
}

/// An extension's mapper: the user attribute `display` is `cn` in capitals.
struct Shouting;

impl EntryMapper for Shouting {
    fn attributes(&self) -> Vec<String> {
        vec!["cn".to_owned()]
    }

    fn map(&self, entry: &Entry, user: FederatedUser) -> FederatedUser {
        let shouted = entry
            .values("cn")
            .iter()
            .map(|cn| cn.to_uppercase())
            .collect();
        user.with_attribute(DISPLAY, shouted)
    }
}

impl MapperKind for Shouting {
    fn mapper(&self, _: &Component) -> FederationResult<Box<dyn EntryMapper>> {
        Ok(Box::new(Shouting))
    }
}

fn shouting(provider: &Component) -> Component {
    Component::new(
        ComponentId::generate(),
        realm(),
        "shouting",
        CustomComponent::new(
            component::LDAP_MAPPER.parse().unwrap(),
            SHOUTING.parse().unwrap(),
        ),
    )
    .child_of(provider.id)
}

#[tokio::test]
async fn users_are_found_by_name_or_address_read_by_mappers_and_checked_by_binding() {
    let server = server().await;
    let federation = federation();
    let directory = component(ComponentId::generate(), settings(&server));
    let role = RoleId::generate();
    let hardcoded = Component::new(
        ComponentId::generate(),
        realm(),
        "role",
        LdapMapper::HardcodedRole { role },
    )
    .child_of(directory.id);
    let mappers = mappers(&directory, vec![hardcoded]);
    let provider = FederationProvider {
        component: &directory,
        mappers: &mappers,
    };
    let (uid, _, password) = person(1);
    let username = uid.parse().unwrap();
    let found = federation
        .find(provider, Lookup::Username(&username))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(found.username, username);
    assert_eq!(found.attributes[attribute::EMAIL], [email(1)]);
    assert_eq!(found.attributes[attribute::FIRST_NAME], ["Given 1"]);
    assert_eq!(found.attributes[attribute::LAST_NAME], ["Person"]);
    assert!(found.roles.contains(&role.into()));
    assert_ne!(found.external_id, "");

    let address = email(1).parse().unwrap();
    let by_email = federation
        .find(provider, Lookup::Email(&address))
        .await
        .unwrap();
    assert_eq!(by_email.as_ref(), Some(&found));
    let without_email = FederationProvider {
        component: &directory,
        mappers: &[],
    };
    assert_eq!(
        federation
            .find(without_email, Lookup::Email(&address))
            .await
            .unwrap(),
        None,
        "addresses are looked up through the mapper reading them"
    );
    assert_eq!(
        federation
            .get(provider, &found.external_id)
            .await
            .unwrap()
            .as_ref(),
        Some(&found)
    );
    assert_eq!(
        federation
            .authenticate(provider, &found.external_id, &password)
            .await
            .unwrap(),
        PasswordCheck::Valid
    );
    assert_eq!(
        federation
            .authenticate(provider, &found.external_id, "wrong")
            .await
            .unwrap(),
        PasswordCheck::Invalid
    );
    assert_eq!(
        federation
            .authenticate(provider, "no-such-entry", &password)
            .await
            .unwrap(),
        PasswordCheck::Invalid
    );
    let nobody = "nobody".parse().unwrap();
    assert_eq!(
        federation
            .find(provider, Lookup::Username(&nobody))
            .await
            .unwrap(),
        None
    );
    federation.check(provider).await.unwrap();
}

#[tokio::test]
async fn extensions_add_kinds_of_mapper() {
    let server = server().await;
    let directory = component(ComponentId::generate(), settings(&server));
    let mappers = mappers(&directory, vec![shouting(&directory)]);
    let provider = FederationProvider {
        component: &directory,
        mappers: &mappers,
    };
    let username = person(2).0.parse().unwrap();

    let without = federation();
    assert_eq!(
        kind(without.find(provider, Lookup::Username(&username)).await),
        Some(FederationErrorKind::Misconfigured),
        "a mapper of an unknown kind is not passed over"
    );

    let extended = LdapUserFederation::new(
        LdapMappers::built_in().with(SHOUTING, Arc::new(Shouting) as Arc<dyn MapperKind>),
    )
    .with_destinations(local());
    let found = extended
        .find(provider, Lookup::Username(&username))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(found.attributes[DISPLAY], ["PERSON 2"]);
    assert_eq!(found.attributes[attribute::LAST_NAME], ["Person"]);
}

#[tokio::test]
async fn searches_keep_to_the_filter_and_refuse_ambiguous_names() {
    let server = server().await;
    let federation = federation();
    let filtered = component(
        ComponentId::generate(),
        LdapFederation {
            users: LdapUsers {
                filter: Some("(uid=user2)".to_owned()),
                ..settings(&server).users
            },
            ..settings(&server)
        },
    );
    let (first, ..) = person(1);
    let (second, ..) = person(2);
    let find = |name: String, component: &Component| {
        let federation = &federation;
        let component = component.clone();
        async move {
            let username = name.parse().unwrap();
            federation
                .find(
                    FederationProvider {
                        component: &component,
                        mappers: &[],
                    },
                    Lookup::Username(&username),
                )
                .await
        }
    };
    assert_eq!(find(first, &filtered).await.unwrap(), None);
    assert!(find(second, &filtered).await.unwrap().is_some());

    let by_surname = component(
        ComponentId::generate(),
        LdapFederation {
            users: LdapUsers {
                username_attribute: attribute("sn"),
                ..settings(&server).users
            },
            ..settings(&server)
        },
    );
    assert_eq!(
        kind(find("person".to_owned(), &by_surname).await),
        Some(FederationErrorKind::Refused)
    );
}

#[tokio::test]
async fn changed_connections_are_used_at_once() {
    let server = server().await;
    let federation = federation();
    let id = ComponentId::generate();
    let check = |component: &Component| {
        let federation = &federation;
        let component = component.clone();
        async move {
            federation
                .check(FederationProvider {
                    component: &component,
                    mappers: &[],
                })
                .await
        }
    };
    let reachable = component(id, settings(&server));
    check(&reachable).await.unwrap();
    let moved = component(
        id,
        LdapFederation {
            connection: LdapConnection {
                urls: vec![LdapUrl::parse(CLOSED).unwrap()],
                ..server.connection()
            },
            ..settings(&server)
        },
    );
    assert_eq!(
        kind(check(&moved).await),
        Some(FederationErrorKind::Unavailable)
    );
    check(&reachable).await.unwrap();

    let custom = Component {
        config: CustomComponent::new(
            component::USER_FEDERATION.parse().unwrap(),
            "custom".parse().unwrap(),
        )
        .into(),
        ..reachable
    };
    assert_eq!(
        kind(check(&custom).await),
        Some(FederationErrorKind::Misconfigured)
    );
}

fn membership(rules: Vec<NameRule>, target: MembershipTarget, selection: Selection) -> LdapMapper {
    membership_from(
        MembershipSource::UserAttribute {
            attribute: attribute("memberOf"),
            name_attribute: attribute("cn"),
            groups_dn: LdapDn::parse(GROUPS).ok(),
            groups_scope: LdapScope::Subtree,
        },
        rules,
        target,
        selection,
    )
}

fn membership_from(
    source: MembershipSource,
    rules: Vec<NameRule>,
    target: MembershipTarget,
    selection: Selection,
) -> LdapMapper {
    LdapMapper::Membership(Box::new(LdapMembership {
        source,
        rules,
        target,
        selection,
        edits: MembershipEdits::Realm,
    }))
}

fn exact(name: &str, target: &str) -> NameRule {
    NameRule::Exact {
        name: name.to_owned(),
        target: target.to_owned(),
    }
}

/// The members of `APP_Admin_GS` (person 1), `APP_keyusers_GS` (1 and 2), `APP_Meters_GS` (2)
/// and `Other_GS` (3), as the filter admitting the members of the first three.
async fn groups(server: &Server) -> String {
    let (alice, bob, carol) = (person(1).1, person(2).1, person(3).1);
    let admins = add_group(&server.plain, "APP_Admin_GS", std::slice::from_ref(&alice)).await;
    let key_users = add_group(&server.plain, "APP_keyusers_GS", &[alice, bob.clone()]).await;
    let meters = add_group(&server.plain, "APP_Meters_GS", std::slice::from_ref(&bob)).await;
    add_group(&server.plain, "Other_GS", &[carol]).await;
    let members: String = [admins, key_users, meters]
        .iter()
        .map(|group| ["(memberOf=", group, ")"].concat())
        .collect();
    ["(|", &members, ")"].concat()
}

/// Client roles from every known group, and a group and a `domain` attribute from the earliest
/// rule's, and `locale` for everyone, below `directory`.
fn translating(directory: &Component) -> Vec<Component> {
    let child = |name: &str, mapper: LdapMapper| {
        Component::new(ComponentId::generate(), realm(), name, mapper).child_of(directory.id)
    };
    let domains = || {
        vec![
            exact("APP_Admin_GS", "/root"),
            exact("APP_keyusers_GS", "/root"),
            exact("APP_Meters_GS", "/root/metering/readers"),
        ]
    };
    let roles = vec![
        exact("APP_keyusers_GS", "KeyUser"),
        NameRule::Pattern {
            pattern: NamePattern::parse("APP_(.+)_GS").unwrap(),
            template: "$1".to_owned(),
        },
    ];
    let app = MembershipTarget::ClientRole {
        client: "app".parse().unwrap(),
    };
    let domain = MembershipTarget::Attribute {
        attribute: "domain".parse().unwrap(),
    };
    vec![
        child("roles", membership(roles, app, Selection::All)),
        child(
            "domain group",
            membership(domains(), MembershipTarget::Group, Selection::First),
        ),
        child("domain", membership(domains(), domain, Selection::First)),
        child(
            "locale",
            LdapMapper::HardcodedAttribute {
                attribute: "locale".parse().unwrap(),
                value: "pl".to_owned(),
            },
        ),
    ]
}

/// One provider in place of one per directory group: the groups a user is in translate to
/// client roles (all of them), a group and a `domain` attribute (the first rule's), and the
/// filter admits the members of the groups the realm knows.
#[tokio::test]
async fn one_provider_translates_directory_groups_into_roles_groups_and_attributes() {
    let server = server().await;
    let filter = groups(&server).await;
    let directory = component(
        ComponentId::generate(),
        LdapFederation {
            users: LdapUsers {
                filter: Some(filter),
                ..settings(&server).users
            },
            ..settings(&server)
        },
    );
    let mappers = mappers(&directory, translating(&directory));
    let provider = FederationProvider {
        component: &directory,
        mappers: &mappers,
    };
    let federation = federation();
    let find = |index: usize| {
        let federation = &federation;
        async move {
            let username = person(index).0.parse().unwrap();
            federation
                .find(provider, Lookup::Username(&username))
                .await
                .unwrap()
        }
    };
    let client_role = |role: &str| RoleRef::Client {
        client: "app".parse().unwrap(),
        role: role.to_owned(),
    };

    let alice = find(1).await.unwrap();
    assert_eq!(
        alice.roles,
        [client_role("Admin"), client_role("KeyUser")].into()
    );
    assert_eq!(alice.groups, [GroupRef::Path("/root".to_owned())].into());
    assert_eq!(alice.attributes["domain"], ["/root"]);
    assert_eq!(alice.attributes["locale"], ["pl"]);

    let bob = find(2).await.unwrap();
    assert_eq!(
        bob.roles,
        [client_role("KeyUser"), client_role("Meters")].into()
    );
    assert_eq!(bob.attributes["domain"], ["/root"]);
    assert_eq!(bob.attributes[attribute::LAST_NAME], ["Person"]);

    assert_eq!(
        find(3).await,
        None,
        "members of no known group are not users"
    );
}

#[tokio::test]
async fn users_are_listed_whole_or_changed_since() {
    let server = server().await;
    let federation = federation();
    let directory = component(ComponentId::generate(), settings(&server));
    let mappers = mappers(&directory, Vec::new());
    let provider = FederationProvider {
        component: &directory,
        mappers: &mappers,
    };
    let listed = |since: Option<kc_model::Timestamp>| {
        let federation = &federation;
        async move {
            let mut names: Vec<String> = federation
                .users(provider, since)
                .await
                .unwrap()
                .into_iter()
                .map(|user| user.username.to_string())
                .collect();
            names.sort();
            names
        }
    };
    let everyone: Vec<String> = (0..USERS).map(|index| person(index).0).collect();
    assert_eq!(listed(None).await, everyone);
    let day = kc_model::TimeDelta::days(1);
    assert_eq!(
        listed(Some(kc_model::Timestamp::now() - day)).await,
        everyone
    );
    assert_eq!(
        listed(Some(kc_model::Timestamp::now() + day)).await,
        Vec::<String>::new()
    );
}

/// Group entries below `ou=groups`, naming their members as `member` says.
fn group_entries(class: &str, member_attribute: &str, member: GroupMember) -> MembershipSource {
    MembershipSource::GroupEntries(GroupEntries {
        dn: LdapDn::parse(GROUPS).unwrap(),
        scope: LdapScope::OneLevel,
        object_classes: vec![attribute(class)],
        member_attribute: attribute(member_attribute),
        member,
        name_attribute: attribute("cn"),
        nesting: Nesting::Direct,
    })
}

#[tokio::test]
async fn memberships_are_read_from_group_entries_by_dn_or_uid() {
    let server = server().await;
    let (alice, bob) = (person(1), person(2));
    add_group(
        &server.plain,
        "APP_Admin_GS",
        std::slice::from_ref(&alice.1),
    )
    .await;
    add_group(
        &server.plain,
        "APP_Meters_GS",
        &[alice.1.clone(), bob.1.clone()],
    )
    .await;
    add_posix_group(&server.plain, "operators", std::slice::from_ref(&bob.0)).await;
    let directory = component(ComponentId::generate(), settings(&server));
    let child = |name: &str, mapper: LdapMapper| {
        Component::new(ComponentId::generate(), realm(), name, mapper).child_of(directory.id)
    };
    let by_uid = GroupMember::Attribute {
        attribute: attribute("uid"),
    };
    let mappers = vec![
        child(
            "by dn",
            membership_from(
                group_entries("groupOfUniqueNames", "uniqueMember", GroupMember::Dn),
                vec![NameRule::Pattern {
                    pattern: NamePattern::parse("APP_(.+)_GS").unwrap(),
                    template: "$1".to_owned(),
                }],
                MembershipTarget::RealmRole,
                Selection::All,
            ),
        ),
        child(
            "by uid",
            membership_from(
                group_entries("posixGroup", "memberUid", by_uid),
                vec![exact("operators", "/operators")],
                MembershipTarget::Group,
                Selection::All,
            ),
        ),
    ];
    let provider = FederationProvider {
        component: &directory,
        mappers: &mappers,
    };
    let federation = federation();
    let find = |uid: String| {
        let federation = &federation;
        async move {
            let username = uid.parse().unwrap();
            federation
                .find(provider, Lookup::Username(&username))
                .await
                .unwrap()
                .unwrap()
        }
    };
    let realm_role = |name: &str| RoleRef::Realm(name.to_owned());
    let alice = find(alice.0).await;
    assert_eq!(
        alice.roles,
        [realm_role("Admin"), realm_role("Meters")].into()
    );
    assert!(alice.groups.is_empty());
    let bob = find(bob.0).await;
    assert_eq!(bob.roles, [realm_role("Meters")].into());
    assert_eq!(bob.groups, [GroupRef::Path("/operators".to_owned())].into());
}

#[tokio::test]
async fn writable_providers_write_profiles_and_passwords_to_the_directory() {
    let server = server().await;
    let federation = federation();
    let directory = component(
        ComponentId::generate(),
        LdapFederation {
            edit_mode: FederationEditMode::Writable,
            ..settings(&server)
        },
    );
    let mappers = mappers(&directory, Vec::new());
    let provider = FederationProvider {
        component: &directory,
        mappers: &mappers,
    };
    assert_eq!(
        federation.written(provider).unwrap(),
        [
            attribute::EMAIL,
            attribute::FIRST_NAME,
            attribute::LAST_NAME
        ]
        .map(str::to_owned)
        .into()
    );
    let (uid, ..) = person(1);
    let username = uid.parse().unwrap();
    let found = federation
        .find(provider, Lookup::Username(&username))
        .await
        .unwrap()
        .unwrap();
    let user = User::new(
        UserId::generate(),
        realm(),
        username.clone(),
        kc_model::Timestamp::now(),
    )
    .with_email("moved@example.org".parse().unwrap(), true)
    .with_name("Given 1", "Renamed");
    federation
        .update(provider, &found.external_id, &user)
        .await
        .unwrap();
    let refreshed = federation
        .get(provider, &found.external_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        refreshed.attributes[attribute::EMAIL],
        ["moved@example.org"]
    );
    assert_eq!(refreshed.attributes[attribute::LAST_NAME], ["Renamed"]);

    federation
        .set_password(provider, &found.external_id, "a-fresh-password")
        .await
        .unwrap();
    assert_eq!(
        federation
            .authenticate(provider, &found.external_id, "a-fresh-password")
            .await
            .unwrap(),
        PasswordCheck::Valid
    );
    assert_eq!(
        kind(
            federation
                .set_password(provider, "no-such-entry", "a-fresh-password")
                .await
        ),
        Some(FederationErrorKind::Refused)
    );
}

#[tokio::test]
async fn writable_providers_create_and_delete_entries() {
    let server = server().await;
    let federation = federation();
    let directory = component(
        ComponentId::generate(),
        LdapFederation {
            edit_mode: FederationEditMode::Writable,
            ..settings(&server)
        },
    );
    let full_name = Component::new(
        ComponentId::generate(),
        realm(),
        "full name",
        LdapMapper::FullName {
            ldap_attribute: attribute("cn"),
        },
    )
    .child_of(directory.id);
    let managed = Component::new(
        ComponentId::generate(),
        realm(),
        "managed",
        LdapMapper::HardcodedLdapAttribute {
            ldap_attribute: attribute("description"),
            value: MANAGED.to_owned(),
        },
    )
    .child_of(directory.id);
    let mappers = mappers(&directory, vec![full_name, managed]);
    let provider = FederationProvider {
        component: &directory,
        mappers: &mappers,
    };
    let newbie = User::new(
        UserId::generate(),
        realm(),
        "newbie".parse().unwrap(),
        kc_model::Timestamp::now(),
    )
    .with_email("newbie@example.org".parse().unwrap(), true)
    .with_name("New", "Bie");
    let external_id = federation.create(provider, &newbie).await.unwrap();
    let found = federation
        .get(provider, &external_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(found.username, newbie.username);
    assert_eq!(found.attributes[attribute::EMAIL], ["newbie@example.org"]);
    assert_eq!(found.attributes[attribute::LAST_NAME], ["Bie"]);
    let entries = LdapDirectory::new(&settings(&server).connection, &local())
        .unwrap()
        .search(&Search {
            base: &LdapDn::parse(PEOPLE).unwrap(),
            scope: Scope::OneLevel,
            filter: &Filter::equals("uid", "newbie"),
            attributes: &["description"],
        })
        .await
        .unwrap();
    assert_eq!(entries[0].values("description"), [MANAGED]);
    assert_eq!(
        federation
            .authenticate(provider, &external_id, "anything")
            .await
            .unwrap(),
        PasswordCheck::Invalid,
        "no password yet"
    );
    federation
        .set_password(provider, &external_id, "newbie-password")
        .await
        .unwrap();
    assert_eq!(
        federation
            .authenticate(provider, &external_id, "newbie-password")
            .await
            .unwrap(),
        PasswordCheck::Valid
    );

    federation.delete(provider, &external_id).await.unwrap();
    assert_eq!(federation.get(provider, &external_id).await.unwrap(), None);
    federation.delete(provider, &external_id).await.unwrap();

    let nameless = User {
        first_name: None,
        last_name: None,
        ..newbie
    };
    let without_cn = FederationProvider {
        component: &directory,
        mappers: &[],
    };
    assert_eq!(
        kind(federation.create(without_cn, &nameless).await),
        Some(FederationErrorKind::Refused),
        "inetOrgPerson needs cn and sn"
    );
}

/// Membership mappers of `directory` whose edits go to the directory: realm roles from the
/// `groupOfUniqueNames` entries, the `/operators` group from the `posixGroup` one; and one
/// whose edits stay in the realm.
fn editing_memberships(directory: &Component) -> Vec<Component> {
    let child = |name: &str, mapper: LdapMapper| {
        Component::new(ComponentId::generate(), realm(), name, mapper).child_of(directory.id)
    };
    let editing = |source, rules, target, edits| {
        LdapMapper::Membership(Box::new(LdapMembership {
            source,
            rules,
            target,
            selection: Selection::All,
            edits,
        }))
    };
    let by_uid = GroupMember::Attribute {
        attribute: attribute("uid"),
    };
    vec![
        child(
            "roles",
            editing(
                group_entries("groupOfUniqueNames", "uniqueMember", GroupMember::Dn),
                vec![
                    exact("APP_Admin_GS", "Admin"),
                    NameRule::Pattern {
                        pattern: NamePattern::parse("APP_(.+)_GS").unwrap(),
                        template: "$1".to_owned(),
                    },
                ],
                MembershipTarget::RealmRole,
                MembershipEdits::Directory,
            ),
        ),
        child(
            "operators",
            editing(
                group_entries("posixGroup", "memberUid", by_uid.clone()),
                vec![exact("operators", "/operators")],
                MembershipTarget::Group,
                MembershipEdits::Directory,
            ),
        ),
        child(
            "kept",
            editing(
                group_entries("posixGroup", "memberUid", by_uid),
                vec![exact("operators", "/kept")],
                MembershipTarget::Group,
                MembershipEdits::Realm,
            ),
        ),
    ]
}

#[tokio::test]
async fn directory_groups_take_the_memberships_the_realm_grants() {
    let server = server().await;
    let (alice, bob, carol) = (person(1), person(2), person(3));
    add_group(
        &server.plain,
        "APP_Admin_GS",
        std::slice::from_ref(&alice.1),
    )
    .await;
    add_posix_group(&server.plain, "operators", std::slice::from_ref(&bob.0)).await;
    let directory = component(
        ComponentId::generate(),
        LdapFederation {
            edit_mode: FederationEditMode::Writable,
            ..settings(&server)
        },
    );
    let mappers = editing_memberships(&directory);
    let provider = FederationProvider {
        component: &directory,
        mappers: &mappers,
    };
    let federation = federation();
    let find = |uid: String| {
        let federation = &federation;
        async move {
            let username = uid.parse().unwrap();
            federation
                .find(provider, Lookup::Username(&username))
                .await
                .unwrap()
                .unwrap()
        }
    };
    let write = |external_id: String, change: GrantChange| {
        let federation = &federation;
        async move {
            federation
                .write_grant(provider, &external_id, &change)
                .await
                .unwrap()
        }
    };
    let admin = || GrantRef::Role(RoleRef::Realm("Admin".to_owned()));
    let operators = || GrantRef::Group(GroupRef::Path("/operators".to_owned()));

    let carol_id = find(carol.0.clone()).await.external_id;
    assert!(write(carol_id.clone(), GrantChange::Grant(admin())).await);
    assert!(
        write(carol_id.clone(), GrantChange::Grant(admin())).await,
        "granting again changes nothing"
    );
    assert!(write(carol_id, GrantChange::Grant(operators())).await);
    let carol = find(carol.0).await;
    assert!(carol.roles.contains(&RoleRef::Realm("Admin".to_owned())));
    assert!(
        carol
            .groups
            .contains(&GroupRef::Path("/operators".to_owned()))
    );

    let alice_id = find(alice.0.clone()).await.external_id;
    assert!(write(alice_id.clone(), GrantChange::Revoke(admin())).await);
    assert!(
        !write(
            alice_id.clone(),
            GrantChange::Grant(GrantRef::Role(RoleRef::Realm("Meters".to_owned())))
        )
        .await,
        "patterns are not translated back"
    );
    assert!(
        !write(
            alice_id,
            GrantChange::Grant(GrantRef::Group(GroupRef::Path("/kept".to_owned())))
        )
        .await,
        "the realm keeps its own edits"
    );
    assert!(find(alice.0).await.roles.is_empty());
    assert!(
        find(bob.0)
            .await
            .groups
            .contains(&GroupRef::Path("/operators".to_owned()))
    );
}

/// The entries below `PEOPLE` whose `cn` is `name`.
async fn people_called(server: &Server, name: &str) -> usize {
    LdapDirectory::new(&settings(server).connection, &local())
        .unwrap()
        .search(&Search {
            base: &LdapDn::parse(PEOPLE).unwrap(),
            scope: Scope::Subtree,
            filter: &Filter::equals("cn", name),
            attributes: &[],
        })
        .await
        .unwrap()
        .len()
}

#[tokio::test]
async fn refused_creations_leave_no_entry() {
    let server = server().await;
    let federation = federation();
    let named_by_cn = |users: LdapUsers| LdapUsers {
        rdn_attribute: attribute("cn"),
        ..users
    };
    let writable = |users: LdapUsers| {
        component(
            ComponentId::generate(),
            LdapFederation {
                edit_mode: FederationEditMode::Writable,
                users,
                ..settings(&server)
            },
        )
    };
    let full_name = |directory: &Component| {
        mappers(
            directory,
            vec![
                Component::new(
                    ComponentId::generate(),
                    realm(),
                    "full name",
                    LdapMapper::FullName {
                        ldap_attribute: attribute("cn"),
                    },
                )
                .child_of(directory.id),
            ],
        )
    };
    let new_user = |username: &str, last_name: &str| {
        User::new(
            UserId::generate(),
            realm(),
            username.parse().unwrap(),
            kc_model::Timestamp::now(),
        )
        .with_name("New", last_name)
    };

    let directory = writable(named_by_cn(settings(&server).users));
    let mappers_of = full_name(&directory);
    let provider = FederationProvider {
        component: &directory,
        mappers: &mappers_of,
    };
    let (taken, _, _) = person(0);
    assert_eq!(
        kind(
            federation
                .create(provider, &new_user(&taken, "Taken"))
                .await
        ),
        Some(FederationErrorKind::Conflict),
        "the directory has a user of that name under another entry name"
    );
    assert_eq!(people_called(&server, "New Taken").await, 0);

    let without_id = writable(LdapUsers {
        uuid_attribute: attribute("employeeNumber"),
        ..named_by_cn(settings(&server).users)
    });
    let mappers_of = full_name(&without_id);
    let provider = FederationProvider {
        component: &without_id,
        mappers: &mappers_of,
    };
    assert_eq!(
        kind(
            federation
                .create(provider, &new_user("idless", "Idless"))
                .await
        ),
        Some(FederationErrorKind::Misconfigured),
        "the entry the directory made has no id"
    );
    assert_eq!(
        people_called(&server, "New Idless").await,
        0,
        "an entry whose creation failed half way is removed again"
    );
}
