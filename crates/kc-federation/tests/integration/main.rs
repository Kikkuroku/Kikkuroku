#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::string_slice,
    clippy::unreachable,
    clippy::arithmetic_side_effects,
    reason = "tests fail by panicking"
)]

mod recheck;

use std::collections::BTreeSet;
use std::sync::Arc;

use kc_federation::testkit::{CREATED_PREFIX, FakeFederation, FakeWrite, settings};
use kc_federation::{
    FederatedUser, FederationErrorKind, Federations, GrantChange, GrantRef, GroupRef, Locked,
    Lookup, PasswordCheck, PasswordHandling, RoleRef, SyncMode, SyncOutcome, remove_imported,
    unlink_imported,
};
use kc_model::vocabulary::{attribute, component, management, required_action};
use kc_model::{
    AdminRoleMapping, Client, ClientId, Component, ComponentId, Email, FederationEditMode,
    FederationLink, GrantOwner, Group, GroupId, LdapFederation, NewUsers, Realm, RealmContext,
    RealmId, Role, RoleId, Tenant, TenantId, Timestamp, User, UserEmail, UserId, UserOrigin,
    Username,
};
use kc_storage::{Page, Store, TenantTransaction, UserQuery};
use kc_storage_memory::MemoryStore;

const PASSWORD: &str = "directory password";

struct Fixture {
    store: MemoryStore,
    tenant: Tenant,
    realm: Realm,
}

impl Fixture {
    async fn new() -> Self {
        let store = MemoryStore::new();
        let tenant = Tenant::new(
            TenantId::generate(),
            "acme".parse().unwrap(),
            Timestamp::now(),
        );
        let sys = store.begin_system().await.unwrap();
        let tenant = sys.tenants().create(tenant).await.unwrap();
        sys.commit().await.unwrap();
        let tx = store.begin(tenant.context()).await.unwrap();
        let realm = tx
            .realms()
            .create(Realm::new(
                RealmId::generate(),
                tenant.context(),
                "main".parse().unwrap(),
            ))
            .await
            .unwrap();
        tx.commit().await.unwrap();
        Self {
            store,
            tenant,
            realm,
        }
    }

    async fn tx(&self) -> Box<dyn TenantTransaction> {
        self.store.begin(self.tenant.context()).await.unwrap()
    }

    async fn provider(
        &self,
        name: &str,
        change: impl FnOnce(LdapFederation) -> LdapFederation,
    ) -> Component {
        let tx = self.tx().await;
        let component = tx
            .components()
            .create(Component::new(
                ComponentId::generate(),
                self.realm.context(),
                name,
                change(settings()),
            ))
            .await
            .unwrap();
        tx.commit().await.unwrap();
        component
    }
}

fn person(external_id: &str, username: &str) -> FederatedUser {
    FederatedUser::new(external_id, username.parse().unwrap())
        .with_attribute(attribute::EMAIL, vec![format!("{username}@example.org")])
        .with_attribute(attribute::FIRST_NAME, vec!["Jane".to_owned()])
        .with_attribute(attribute::LAST_NAME, vec!["Doe".to_owned()])
}

fn federations(kind: FakeFederation) -> Federations {
    Federations::default().with(component::LDAP, Arc::new(kind))
}

fn username(name: &str) -> Username {
    name.parse().unwrap()
}

fn link(user: &User) -> &FederationLink {
    match &user.origin {
        UserOrigin::Federated(link) => link,
        origin => panic!("{origin:?} is no federation link"),
    }
}

#[tokio::test]
async fn users_found_at_a_provider_are_imported_once() {
    let fixture = Fixture::new().await;
    let provider = fixture.provider("directory", |settings| settings).await;
    let federations =
        federations(FakeFederation::default().with_user(person("1", "jane"), PASSWORD));
    let tx = fixture.tx().await;
    let jane = username("jane");
    let imported = federations
        .import(
            tx.as_ref(),
            &fixture.realm,
            &[Lookup::Username(&jane)],
            Timestamp::now(),
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(imported.username, jane);
    assert_eq!(link(&imported).provider, provider.id);
    assert_eq!(link(&imported).external_id, "1");
    assert!(imported.email.as_ref().is_some_and(|email| !email.verified));
    assert_eq!(imported.first_name.as_deref(), Some("Jane"));

    let email: Email = "jane@example.org".parse().unwrap();
    let again = federations
        .import(
            tx.as_ref(),
            &fixture.realm,
            &[Lookup::Email(&email)],
            Timestamp::now(),
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(again.id, imported.id);
    let stored = tx
        .users()
        .get_by_username(fixture.realm.context(), &jane)
        .await
        .unwrap();
    assert_eq!(stored.map(|user| user.id), Some(imported.id));

    let nobody = username("nobody");
    assert!(
        federations
            .import(
                tx.as_ref(),
                &fixture.realm,
                &[Lookup::Username(&nobody)],
                Timestamp::now()
            )
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn providers_are_asked_by_priority_passing_over_unavailable_and_disabled_ones() {
    let fixture = Fixture::new().await;
    let unreachable = fixture
        .provider("unreachable", |settings| LdapFederation {
            priority: 0,
            ..settings
        })
        .await;
    let disabled = fixture
        .provider("disabled", |settings| LdapFederation {
            enabled: false,
            priority: 1,
            ..settings
        })
        .await;
    let second = fixture
        .provider("second", |settings| LdapFederation {
            priority: 3,
            ..settings
        })
        .await;
    let first = fixture
        .provider("first", |settings| LdapFederation {
            priority: 2,
            ..settings
        })
        .await;
    let federations = federations(
        FakeFederation::default()
            .with_user(person("1", "jane"), PASSWORD)
            .unavailable("unreachable"),
    );
    let tx = fixture.tx().await;
    let jane = username("jane");
    let imported = federations
        .import(
            tx.as_ref(),
            &fixture.realm,
            &[Lookup::Username(&jane)],
            Timestamp::now(),
        )
        .await
        .unwrap()
        .unwrap();
    let provider = link(&imported).provider;
    assert_eq!(provider, first.id);
    assert!(![second.id, disabled.id, unreachable.id].contains(&provider));
}

#[tokio::test]
async fn imported_users_are_refreshed_and_removed_with_their_entries() {
    let fixture = Fixture::new().await;
    let provider = fixture
        .provider("directory", |settings| LdapFederation {
            trust_email: true,
            ..settings
        })
        .await;
    let directory = FakeFederation::default().with_user(person("1", "jane"), PASSWORD);
    let tx = fixture.tx().await;
    let jane = username("jane");
    let imported = federations(directory.clone())
        .import(
            tx.as_ref(),
            &fixture.realm,
            &[Lookup::Username(&jane)],
            Timestamp::now(),
        )
        .await
        .unwrap()
        .unwrap();
    assert!(imported.email.as_ref().is_some_and(|email| email.verified));

    let renamed = FederatedUser {
        username: username("jane.doe"),
        ..person("1", "jane").with_attribute(attribute::LAST_NAME, vec!["Roe".to_owned()])
    };
    let refreshed = federations(directory.clone().with_user(renamed, PASSWORD))
        .refresh(tx.as_ref(), &fixture.realm, imported.clone())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(refreshed.id, imported.id);
    assert_eq!(refreshed.username, username("jane.doe"));
    assert_eq!(refreshed.last_name.as_deref(), Some("Roe"));

    let unchanged = federations(directory.clone().unavailable("directory"))
        .refresh(tx.as_ref(), &fixture.realm, refreshed.clone())
        .await;
    assert_eq!(
        unchanged.err().map(|err| err.kind()),
        Some(FederationErrorKind::Unavailable)
    );

    let local = tx
        .users()
        .create(User::new(
            UserId::generate(),
            fixture.realm.context(),
            username("local"),
            Timestamp::now(),
        ))
        .await
        .unwrap();
    let gone = federations(FakeFederation::default());
    assert_eq!(
        gone.refresh(tx.as_ref(), &fixture.realm, local.clone())
            .await
            .unwrap(),
        Some(local)
    );
    assert_eq!(
        gone.refresh(tx.as_ref(), &fixture.realm, refreshed.clone())
            .await
            .unwrap(),
        None
    );
    assert!(
        tx.users()
            .get(fixture.realm.context(), refreshed.id)
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(link(&imported).provider, provider.id);
}

#[tokio::test]
async fn users_of_disabled_providers_stay_but_have_no_valid_password() {
    let fixture = Fixture::new().await;
    let provider = fixture.provider("directory", |settings| settings).await;
    let federations =
        federations(FakeFederation::default().with_user(person("1", "jane"), PASSWORD));
    let tx = fixture.tx().await;
    let jane = username("jane");
    let imported = federations
        .import(
            tx.as_ref(),
            &fixture.realm,
            &[Lookup::Username(&jane)],
            Timestamp::now(),
        )
        .await
        .unwrap()
        .unwrap();
    let password = |password| (password, false);
    assert_eq!(
        federations
            .authenticate(tx.as_ref(), &fixture.realm, &imported, password(PASSWORD))
            .await
            .unwrap(),
        Some(PasswordCheck::Valid)
    );
    assert_eq!(
        federations
            .authenticate(tx.as_ref(), &fixture.realm, &imported, password("wrong"))
            .await
            .unwrap(),
        Some(PasswordCheck::Invalid)
    );

    let settings = provider.config.ldap_federation().unwrap().clone();
    let disabled = tx
        .components()
        .update(Component::new(
            provider.id,
            fixture.realm.context(),
            provider.name.clone(),
            LdapFederation {
                enabled: false,
                ..settings.clone()
            },
        ))
        .await
        .unwrap();
    assert_eq!(
        federations
            .refresh(tx.as_ref(), &fixture.realm, imported.clone())
            .await
            .unwrap(),
        Some(imported.clone())
    );
    assert_eq!(
        federations
            .authenticate(tx.as_ref(), &fixture.realm, &imported, password(PASSWORD))
            .await
            .unwrap(),
        Some(PasswordCheck::Invalid)
    );

    tx.components()
        .update(Component::new(
            disabled.id,
            fixture.realm.context(),
            disabled.name.clone(),
            LdapFederation {
                edit_mode: FederationEditMode::Unsynced,
                ..settings
            },
        ))
        .await
        .unwrap();
    assert_eq!(
        federations
            .authenticate(tx.as_ref(), &fixture.realm, &imported, (PASSWORD, true))
            .await
            .unwrap(),
        None
    );
    assert_eq!(
        federations
            .authenticate(tx.as_ref(), &fixture.realm, &imported, password(PASSWORD))
            .await
            .unwrap(),
        Some(PasswordCheck::Valid)
    );

    tx.components()
        .delete(fixture.realm.context(), provider.id)
        .await
        .unwrap();
    assert_eq!(
        federations
            .authenticate(tx.as_ref(), &fixture.realm, &imported, password(PASSWORD))
            .await
            .unwrap(),
        Some(PasswordCheck::Invalid)
    );
}

#[tokio::test]
async fn expired_passwords_are_changed_at_writable_providers_only() {
    let fixture = Fixture::new().await;
    let read_only = fixture.provider("read-only", |settings| settings).await;
    let writable = fixture
        .provider("writable", |settings| LdapFederation {
            edit_mode: FederationEditMode::Writable,
            priority: 1,
            ..settings
        })
        .await;
    let directory = FakeFederation::default()
        .with_user(person("1", "jane"), PASSWORD)
        .with_user(person("2", "john"), PASSWORD)
        .answering("1", PasswordCheck::Expired)
        .answering("2", PasswordCheck::Disabled);
    let federations = federations(directory);
    let tx = fixture.tx().await;
    let imported = |name: &str| {
        let federations = &federations;
        let (tx, realm) = (tx.as_ref(), &fixture.realm);
        let name = username(name);
        async move {
            federations
                .import(tx, realm, &[Lookup::Username(&name)], Timestamp::now())
                .await
                .unwrap()
                .unwrap()
        }
    };
    let jane = imported("jane").await;
    let john = imported("john").await;
    let check = |user: User| {
        let federations = &federations;
        let (tx, realm) = (tx.as_ref(), &fixture.realm);
        async move {
            federations
                .authenticate(tx, realm, &user, (PASSWORD, false))
                .await
                .unwrap()
        }
    };
    assert_eq!(link(&jane).provider, read_only.id);
    assert_eq!(check(jane.clone()).await, Some(PasswordCheck::Invalid));
    assert_eq!(check(john).await, Some(PasswordCheck::Disabled));

    let moved = User {
        origin: UserOrigin::Federated(FederationLink {
            provider: writable.id,
            ..link(&jane).clone()
        }),
        ..jane
    };
    assert_eq!(check(moved).await, Some(PasswordCheck::Expired));
}

#[tokio::test]
async fn writable_providers_ask_their_users_for_new_passwords() {
    let fixture = Fixture::new().await;
    let read_only = fixture.provider("read-only", |settings| settings).await;
    let writable = fixture
        .provider("writable", |settings| LdapFederation {
            edit_mode: FederationEditMode::Writable,
            priority: 1,
            ..settings
        })
        .await;
    let asking = |change| {
        federations(
            FakeFederation::default()
                .with_user(person("1", "jane").with_password_change(change), PASSWORD),
        )
    };
    let tx = fixture.tx().await;
    let imported = asking(true)
        .import(
            tx.as_ref(),
            &fixture.realm,
            &[Lookup::Username(&username("jane"))],
            Timestamp::now(),
        )
        .await
        .unwrap()
        .unwrap();
    let update_password = |user: &User| {
        user.required_actions
            .iter()
            .any(|action| action.as_str() == required_action::UPDATE_PASSWORD)
    };
    assert_eq!(link(&imported).provider, read_only.id);
    assert!(
        !update_password(&imported),
        "a read-only provider takes no password"
    );

    let moved = tx
        .users()
        .update(User {
            origin: UserOrigin::Federated(FederationLink {
                provider: writable.id,
                ..link(&imported).clone()
            }),
            ..imported
        })
        .await
        .unwrap();
    let asked = asking(true)
        .refresh(tx.as_ref(), &fixture.realm, moved)
        .await
        .unwrap()
        .unwrap();
    assert!(update_password(&asked));
    let changed = asking(false)
        .refresh(tx.as_ref(), &fixture.realm, asked)
        .await
        .unwrap()
        .unwrap();
    assert!(!update_password(&changed));
}

#[tokio::test]
async fn writable_providers_take_the_grants_their_mappers_translate_back() {
    let fixture = Fixture::new().await;
    let read_only = fixture.provider("read-only", |settings| settings).await;
    let writable = fixture
        .provider("writable", |settings| LdapFederation {
            edit_mode: FederationEditMode::Writable,
            priority: 1,
            ..settings
        })
        .await;
    let tx = fixture.tx().await;
    let realm = fixture.realm.context();
    let role = |name: &str| Role::realm_role(RoleId::generate(), realm, name.parse().unwrap());
    let admin = tx.roles().create(role("admin")).await.unwrap().id;
    let reader = tx.roles().create(role("reader")).await.unwrap().id;
    let staff = tx
        .groups()
        .create(Group::new(
            GroupId::generate(),
            realm,
            "staff".parse().unwrap(),
        ))
        .await
        .unwrap()
        .id;
    let directory = FakeFederation::default()
        .with_user(person("1", "jane"), PASSWORD)
        .with_translated(GrantRef::Role(RoleRef::Realm("admin".to_owned())))
        .with_translated(GrantRef::Group(GroupRef::Path("/staff".to_owned())));
    let federations = federations(directory.clone());
    let imported = federations
        .import(
            tx.as_ref(),
            &fixture.realm,
            &[Lookup::Username(&username("jane"))],
            Timestamp::now(),
        )
        .await
        .unwrap()
        .unwrap();
    let write = |user: User, change: GrantChange| {
        let federations = &federations;
        let (tx, realm) = (tx.as_ref(), &fixture.realm);
        async move {
            federations
                .write_grant(tx, realm, &user, &change)
                .await
                .unwrap()
        }
    };
    let granted = |role| GrantChange::Grant(GrantRef::Role(RoleRef::Id(role)));
    assert_eq!(link(&imported).provider, read_only.id);
    assert_eq!(
        write(imported.clone(), granted(admin)).await,
        None,
        "a read-only provider takes no grants"
    );

    let jane = User {
        origin: UserOrigin::Federated(FederationLink {
            provider: writable.id,
            ..link(&imported).clone()
        }),
        ..imported
    };
    let owner = Some(GrantOwner::Federation {
        provider: writable.id,
    });
    assert_eq!(write(jane.clone(), granted(admin)).await, owner);
    assert_eq!(
        write(
            jane.clone(),
            GrantChange::Revoke(GrantRef::Group(GroupRef::Id(staff)))
        )
        .await,
        owner
    );
    assert_eq!(
        write(jane.clone(), granted(reader)).await,
        None,
        "no mapper translates the role back"
    );
    assert_eq!(write(jane, granted(RoleId::generate())).await, None);
    assert_eq!(
        directory.writes(),
        [
            FakeWrite::Grant {
                external_id: "1".to_owned(),
                change: GrantChange::Grant(GrantRef::Role(RoleRef::Realm("admin".to_owned()))),
            },
            FakeWrite::Grant {
                external_id: "1".to_owned(),
                change: GrantChange::Revoke(GrantRef::Group(GroupRef::Path("/staff".to_owned()))),
            },
        ]
    );
}

#[tokio::test]
async fn users_clashing_with_local_ones_are_conflicts() {
    let fixture = Fixture::new().await;
    fixture.provider("directory", |settings| settings).await;
    let federations =
        federations(FakeFederation::default().with_user(person("1", "jane"), PASSWORD));
    let tx = fixture.tx().await;
    tx.users()
        .create(User::new(
            UserId::generate(),
            fixture.realm.context(),
            username("jane"),
            Timestamp::now(),
        ))
        .await
        .unwrap();
    let jane = username("jane");
    let clash = federations
        .import(
            tx.as_ref(),
            &fixture.realm,
            &[Lookup::Username(&jane)],
            Timestamp::now(),
        )
        .await;
    assert_eq!(
        clash.err().map(|err| err.kind()),
        Some(FederationErrorKind::Conflict)
    );
}

#[tokio::test]
async fn providers_set_attributes_and_own_the_grants_they_make() {
    let fixture = Fixture::new().await;
    fixture.provider("directory", |settings| settings).await;
    let tx = fixture.tx().await;
    let realm = fixture.realm.context();
    let role = |name: &str| Role::realm_role(RoleId::generate(), realm, name.parse().unwrap());
    let (reader, editor, admin) = (
        tx.roles().create(role("reader")).await.unwrap().id,
        tx.roles().create(role("editor")).await.unwrap().id,
        tx.roles().create(role("admin")).await.unwrap().id,
    );
    let staff = tx
        .groups()
        .create(Group::new(
            GroupId::generate(),
            realm,
            "staff".parse().unwrap(),
        ))
        .await
        .unwrap()
        .id;
    let granting =
        |user: FederatedUser| federations(FakeFederation::default().with_user(user, PASSWORD));
    let jane = person("1", "jane")
        .with_attribute("department", vec!["it".to_owned(), "ops".to_owned()])
        .with_role(reader)
        .with_role(editor)
        .with_role(RoleId::generate())
        .with_group(staff);
    let name = username("jane");
    let imported = granting(jane.clone())
        .import(
            tx.as_ref(),
            &fixture.realm,
            &[Lookup::Username(&name)],
            Timestamp::now(),
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(imported.attributes["department"], ["it", "ops"]);
    tx.users()
        .grant_role(realm, imported.id, admin)
        .await
        .unwrap();
    assert_eq!(
        tx.users().role_mappings(realm, imported.id).await.unwrap(),
        BTreeSet::from([reader, editor, admin]),
        "roles that do not exist are passed over"
    );
    assert_eq!(
        tx.users()
            .group_memberships(realm, imported.id)
            .await
            .unwrap(),
        BTreeSet::from([staff])
    );

    let narrowed = FederatedUser {
        roles: BTreeSet::from([reader.into(), admin.into()]),
        groups: BTreeSet::new(),
        ..jane.with_attribute("department", Vec::new())
    };
    let refreshed = granting(narrowed)
        .refresh(tx.as_ref(), &fixture.realm, imported.clone())
        .await
        .unwrap()
        .unwrap();
    assert!(!refreshed.attributes.contains_key("department"));
    assert_eq!(
        tx.users().role_mappings(realm, imported.id).await.unwrap(),
        BTreeSet::from([reader, admin]),
        "only the grants the provider made are taken away"
    );
    assert_eq!(
        tx.users()
            .group_memberships(realm, imported.id)
            .await
            .unwrap(),
        BTreeSet::new()
    );
}

#[tokio::test]
async fn roles_and_groups_are_also_named_by_name_and_path() {
    let fixture = Fixture::new().await;
    fixture.provider("directory", |settings| settings).await;
    let tx = fixture.tx().await;
    let realm = fixture.realm.context();
    let app = tx
        .clients()
        .create(Client::new(
            ClientId::generate(),
            realm,
            "app".parse().unwrap(),
        ))
        .await
        .unwrap();
    let operator = tx
        .roles()
        .create(Role::client_role(
            RoleId::generate(),
            realm,
            app.id,
            "Operator".parse().unwrap(),
        ))
        .await
        .unwrap()
        .id;
    let auditor = tx
        .roles()
        .create(Role::realm_role(
            RoleId::generate(),
            realm,
            "auditor".parse().unwrap(),
        ))
        .await
        .unwrap()
        .id;
    let root = tx
        .groups()
        .create(Group::new(
            GroupId::generate(),
            realm,
            "root".parse().unwrap(),
        ))
        .await
        .unwrap();
    let meters = tx
        .groups()
        .create(Group::child_of(
            &root,
            GroupId::generate(),
            "meters".parse().unwrap(),
        ))
        .await
        .unwrap()
        .id;
    let jane = person("1", "jane")
        .with_role(RoleRef::Client {
            client: "app".parse().unwrap(),
            role: "Operator".to_owned(),
        })
        .with_role(RoleRef::Client {
            client: "app".parse().unwrap(),
            role: "Missing".to_owned(),
        })
        .with_role(RoleRef::Client {
            client: "other".parse().unwrap(),
            role: "Operator".to_owned(),
        })
        .with_role(RoleRef::Realm("auditor".to_owned()))
        .with_role(RoleRef::Realm("not a valid role name ".to_owned()))
        .with_group(GroupRef::Path("/root/meters".to_owned()))
        .with_group(GroupRef::Path("/root/missing".to_owned()));
    let name = username("jane");
    let imported = federations(FakeFederation::default().with_user(jane, PASSWORD))
        .import(
            tx.as_ref(),
            &fixture.realm,
            &[Lookup::Username(&name)],
            Timestamp::now(),
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        tx.users().role_mappings(realm, imported.id).await.unwrap(),
        BTreeSet::from([operator, auditor])
    );
    assert_eq!(
        tx.users()
            .group_memberships(realm, imported.id)
            .await
            .unwrap(),
        BTreeSet::from([meters])
    );
}

/// What the admin role test grants: `boss` (composite of `manage-users`), `reader`,
/// `operators` (below `admins`, which maps `manage-users`) and `staff`.
struct AdminGrants {
    boss: RoleId,
    reader: RoleId,
    operators: GroupId,
    staff: GroupId,
}

async fn admin_grants(tx: &dyn TenantTransaction, realm: RealmContext) -> AdminGrants {
    let management = tx
        .clients()
        .create(Client::new(
            ClientId::generate(),
            realm,
            management::CLIENT_ID.parse().unwrap(),
        ))
        .await
        .unwrap();
    let manage_users = tx
        .roles()
        .create(Role::client_role(
            RoleId::generate(),
            realm,
            management.id,
            management::role::MANAGE_USERS.parse().unwrap(),
        ))
        .await
        .unwrap()
        .id;
    let boss = tx
        .roles()
        .create(
            Role::realm_role(RoleId::generate(), realm, "boss".parse().unwrap())
                .with_composites([manage_users]),
        )
        .await
        .unwrap()
        .id;
    let reader = tx
        .roles()
        .create(Role::realm_role(
            RoleId::generate(),
            realm,
            "reader".parse().unwrap(),
        ))
        .await
        .unwrap()
        .id;
    let admins = tx
        .groups()
        .create(Group {
            role_mappings: [manage_users].into(),
            ..Group::new(GroupId::generate(), realm, "admins".parse().unwrap())
        })
        .await
        .unwrap();
    let operators = tx
        .groups()
        .create(Group::child_of(
            &admins,
            GroupId::generate(),
            "operators".parse().unwrap(),
        ))
        .await
        .unwrap()
        .id;
    let staff = tx
        .groups()
        .create(Group::new(
            GroupId::generate(),
            realm,
            "staff".parse().unwrap(),
        ))
        .await
        .unwrap()
        .id;
    AdminGrants {
        boss,
        reader,
        operators,
        staff,
    }
}

#[tokio::test]
async fn providers_grant_admin_roles_only_when_allowed() {
    let fixture = Fixture::new().await;
    let provider = fixture.provider("directory", |settings| settings).await;
    let tx = fixture.tx().await;
    let realm = fixture.realm.context();
    let AdminGrants {
        boss,
        reader,
        operators,
        staff,
    } = admin_grants(tx.as_ref(), realm).await;
    let jane = person("1", "jane")
        .with_role(boss)
        .with_role(reader)
        .with_group(operators)
        .with_group(staff);
    let granting = federations(FakeFederation::default().with_user(jane, PASSWORD));
    let name = username("jane");
    let imported = granting
        .import(
            tx.as_ref(),
            &fixture.realm,
            &[Lookup::Username(&name)],
            Timestamp::now(),
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        tx.users().role_mappings(realm, imported.id).await.unwrap(),
        BTreeSet::from([reader]),
        "roles reaching realm-management through composites are admin roles"
    );
    assert_eq!(
        tx.users()
            .group_memberships(realm, imported.id)
            .await
            .unwrap(),
        BTreeSet::from([staff]),
        "groups inherit their ancestors' admin roles"
    );

    let settings = provider.config.ldap_federation().unwrap().clone();
    tx.components()
        .update(Component::new(
            provider.id,
            realm,
            provider.name.clone(),
            LdapFederation {
                admin_roles: AdminRoleMapping::Allowed,
                ..settings
            },
        ))
        .await
        .unwrap();
    granting
        .refresh(tx.as_ref(), &fixture.realm, imported.clone())
        .await
        .unwrap();
    assert_eq!(
        tx.users().role_mappings(realm, imported.id).await.unwrap(),
        BTreeSet::from([boss, reader])
    );
    assert_eq!(
        tx.users()
            .group_memberships(realm, imported.id)
            .await
            .unwrap(),
        BTreeSet::from([operators, staff])
    );
}

#[tokio::test]
async fn full_syncs_import_refresh_and_remove_users() {
    let fixture = Fixture::new().await;
    let provider = fixture.provider("directory", |settings| settings).await;
    let directory = FakeFederation::default()
        .with_user(person("1", "jane"), PASSWORD)
        .with_user(person("2", "john"), PASSWORD);
    let tx = fixture.tx().await;
    tx.users()
        .create(User::new(
            UserId::generate(),
            fixture.realm.context(),
            username("bob"),
            Timestamp::now(),
        ))
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let sync = |directory: FakeFederation, mode: SyncMode| {
        let fixture = &fixture;
        async move {
            federations(directory)
                .sync(
                    &fixture.store,
                    &fixture.realm,
                    provider.id,
                    mode,
                    Timestamp::now(),
                )
                .await
        }
    };

    let first = sync(directory.clone(), SyncMode::Full).await.unwrap();
    assert_eq!(
        first,
        SyncOutcome {
            added: 2,
            ..SyncOutcome::default()
        }
    );
    let again = sync(directory.clone(), SyncMode::Full).await.unwrap();
    assert_eq!(again.refreshed, 2);

    let without_john = FakeFederation::default()
        .with_user(person("1", "jane"), PASSWORD)
        .with_user(person("3", "bob"), PASSWORD);
    let changed = sync(
        without_john.clone(),
        SyncMode::Changed {
            since: Timestamp::now(),
        },
    )
    .await
    .unwrap();
    assert_eq!(
        changed,
        SyncOutcome {
            refreshed: 1,
            failed: 1,
            ..SyncOutcome::default()
        },
        "a changed sync removes nobody, and a clash with a local user is a failure"
    );
    let full = sync(without_john, SyncMode::Full).await.unwrap();
    assert_eq!(full.removed, 1);

    let tx = fixture.tx().await;
    let names: Vec<String> = tx
        .users()
        .search(fixture.realm.context(), &UserQuery::default(), Page::ALL)
        .await
        .unwrap()
        .into_iter()
        .map(|user| user.username.to_string())
        .collect();
    assert_eq!(names, ["bob", "jane"], "the local bob stays");
}

#[tokio::test]
async fn disabled_and_unknown_providers_are_not_synced() {
    let fixture = Fixture::new().await;
    let disabled = fixture
        .provider("directory", |settings| LdapFederation {
            enabled: false,
            ..settings
        })
        .await;
    let federations = federations(FakeFederation::default());
    for provider in [disabled.id, ComponentId::generate()] {
        let refused = federations
            .sync(
                &fixture.store,
                &fixture.realm,
                provider,
                SyncMode::Full,
                Timestamp::now(),
            )
            .await;
        assert_eq!(
            refused.err().map(|err| err.kind()),
            Some(FederationErrorKind::Misconfigured)
        );
    }
}

#[tokio::test]
async fn read_only_providers_lock_what_they_set() {
    let fixture = Fixture::new().await;
    fixture.provider("directory", |settings| settings).await;
    let directory = FakeFederation::default().with_user(
        person("1", "jane").with_attribute("phone", vec!["1".to_owned()]),
        PASSWORD,
    );
    let reading = federations(directory.clone());
    let tx = fixture.tx().await;
    let jane = username("jane");
    let imported = reading
        .import(
            tx.as_ref(),
            &fixture.realm,
            &[Lookup::Username(&jane)],
            Timestamp::now(),
        )
        .await
        .unwrap()
        .unwrap();
    let locked = reading
        .locked(tx.as_ref(), &fixture.realm, &imported)
        .await
        .unwrap();
    assert_eq!(
        locked.attributes,
        [
            attribute::USERNAME,
            attribute::EMAIL,
            attribute::FIRST_NAME,
            attribute::LAST_NAME,
            "phone"
        ]
        .map(str::to_owned)
        .into()
    );
    assert_eq!(locked.password, PasswordHandling::Locked);
    let local = tx
        .users()
        .create(User::new(
            UserId::generate(),
            fixture.realm.context(),
            username("local"),
            Timestamp::now(),
        ))
        .await
        .unwrap();
    assert_eq!(
        reading
            .locked(tx.as_ref(), &fixture.realm, &local)
            .await
            .unwrap(),
        Locked::default()
    );
    tx.commit().await.unwrap();
}

#[tokio::test]
async fn unsynced_users_keep_their_own_profile() {
    let directory = FakeFederation::default().with_user(person("1", "jane"), PASSWORD);
    let reading = federations(directory.clone());
    let jane = username("jane");
    let unsynced = Fixture::new().await;
    unsynced
        .provider("directory", |settings| LdapFederation {
            edit_mode: FederationEditMode::Unsynced,
            ..settings
        })
        .await;
    let tx = unsynced.tx().await;
    let imported = reading
        .import(
            tx.as_ref(),
            &unsynced.realm,
            &[Lookup::Username(&jane)],
            Timestamp::now(),
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        reading
            .locked(tx.as_ref(), &unsynced.realm, &imported)
            .await
            .unwrap(),
        Locked::default()
    );
    let edited = tx
        .users()
        .update(User {
            last_name: Some("Roe".to_owned()),
            ..imported
        })
        .await
        .unwrap();
    let disabled =
        federations(directory.with_user(person("1", "jane").with_enabled(false), PASSWORD));
    let refreshed = disabled
        .refresh(tx.as_ref(), &unsynced.realm, edited)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        refreshed.last_name.as_deref(),
        Some("Roe"),
        "an unsynced user keeps their own profile"
    );
    assert!(
        !refreshed.enabled,
        "and follows the provider's enabled state"
    );
}

#[tokio::test]
async fn imported_users_are_removed_or_made_local() {
    let fixture = Fixture::new().await;
    let directory = fixture.provider("directory", |settings| settings).await;
    let other = fixture
        .provider("other", |settings| LdapFederation {
            priority: 1,
            ..settings
        })
        .await;
    let tx = fixture.tx().await;
    let realm = fixture.realm.context();
    let reader = tx
        .roles()
        .create(Role::realm_role(
            RoleId::generate(),
            realm,
            "reader".parse().unwrap(),
        ))
        .await
        .unwrap()
        .id;
    tx.commit().await.unwrap();
    let both = FakeFederation::default()
        .with_user(person("1", "jane").with_role(reader), PASSWORD)
        .with_user(person("2", "john"), PASSWORD);
    for provider in [directory.id, other.id] {
        federations(both.clone())
            .sync(
                &fixture.store,
                &fixture.realm,
                provider,
                SyncMode::Full,
                Timestamp::now(),
            )
            .await
            .unwrap();
    }

    let unlinked = unlink_imported(&fixture.store, &fixture.realm, directory.id)
        .await
        .unwrap();
    assert_eq!(unlinked, 2);
    let tx = fixture.tx().await;
    let jane = tx
        .users()
        .get_by_username(realm, &username("jane"))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(jane.origin, UserOrigin::Local);
    assert_eq!(
        tx.users().role_mappings(realm, jane.id).await.unwrap(),
        BTreeSet::from([reader])
    );
    tx.rollback().await.unwrap();

    assert_eq!(
        remove_imported(&fixture.store, &fixture.realm, directory.id)
            .await
            .unwrap(),
        0,
        "unlinked users are no longer the provider's"
    );
    let tx = fixture.tx().await;
    assert_eq!(
        tx.users()
            .count(realm, &UserQuery::default())
            .await
            .unwrap(),
        2,
        "the other provider imported nobody new: its users clash with the local ones"
    );
    tx.rollback().await.unwrap();

    federations(FakeFederation::default().with_user(person("3", "ann"), PASSWORD))
        .sync(
            &fixture.store,
            &fixture.realm,
            other.id,
            SyncMode::Full,
            Timestamp::now(),
        )
        .await
        .unwrap();
    assert_eq!(
        remove_imported(&fixture.store, &fixture.realm, other.id)
            .await
            .unwrap(),
        1
    );
    let tx = fixture.tx().await;
    assert_eq!(
        tx.users()
            .count(realm, &UserQuery::default())
            .await
            .unwrap(),
        2
    );
}

#[tokio::test]
async fn writable_providers_take_profiles_and_passwords() {
    let fixture = Fixture::new().await;
    fixture
        .provider("directory", |settings| LdapFederation {
            edit_mode: FederationEditMode::Writable,
            ..settings
        })
        .await;
    let directory = FakeFederation::default().with_user(person("1", "jane"), PASSWORD);
    let writing = federations(directory.clone());
    let tx = fixture.tx().await;
    let jane = username("jane");
    let imported = writing
        .import(
            tx.as_ref(),
            &fixture.realm,
            &[Lookup::Username(&jane)],
            Timestamp::now(),
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        writing
            .locked(tx.as_ref(), &fixture.realm, &imported)
            .await
            .unwrap(),
        Locked {
            attributes: [attribute::USERNAME.to_owned()].into(),
            password: PasswordHandling::Provider,
        },
        "what the provider writes back is the realm's to change"
    );
    let renamed = User {
        last_name: Some("Roe".to_owned()),
        ..imported.clone()
    };
    writing
        .write_profile(tx.as_ref(), &fixture.realm, &renamed)
        .await
        .unwrap();
    writing
        .write_password(tx.as_ref(), &fixture.realm, &imported, "new password")
        .await
        .unwrap();
    assert_eq!(
        directory.writes(),
        [
            FakeWrite::Profile {
                external_id: "1".to_owned(),
                user: Box::new(renamed),
            },
            FakeWrite::Password {
                external_id: "1".to_owned(),
                password: "new password".to_owned(),
            },
            FakeWrite::Profile {
                external_id: "1".to_owned(),
                user: Box::new(imported.clone()),
            },
        ],
        "a password is followed by the profile, which may enable the account"
    );

    let local = tx
        .users()
        .create(User::new(
            UserId::generate(),
            fixture.realm.context(),
            username("local"),
            Timestamp::now(),
        ))
        .await
        .unwrap();
    writing
        .write_profile(tx.as_ref(), &fixture.realm, &local)
        .await
        .unwrap();
    assert_eq!(
        writing
            .write_password(tx.as_ref(), &fixture.realm, &local, "new password")
            .await
            .err()
            .map(|err| err.kind()),
        Some(FederationErrorKind::Misconfigured),
        "a local user's password is the realm's"
    );
    assert_eq!(directory.writes().len(), 3);
}

#[tokio::test]
async fn addresses_users_write_to_trusted_providers_stay_unverified() {
    let fixture = Fixture::new().await;
    fixture
        .provider("directory", |settings| LdapFederation {
            edit_mode: FederationEditMode::Writable,
            trust_email: true,
            ..settings
        })
        .await;
    let directory = FakeFederation::default().with_user(person("1", "jane"), PASSWORD);
    let tx = fixture.tx().await;
    let jane = username("jane");
    let imported = federations(directory.clone())
        .import(
            tx.as_ref(),
            &fixture.realm,
            &[Lookup::Username(&jane)],
            Timestamp::now(),
        )
        .await
        .unwrap()
        .unwrap();
    assert!(imported.email.as_ref().is_some_and(|email| email.verified));
    let address = |text: &str| text.parse::<Email>().unwrap();
    let changed = User {
        email: Some(UserEmail {
            address: address("chosen@example.org"),
            verified: false,
        }),
        ..imported
    };
    let written_back =
        person("1", "jane").with_attribute(attribute::EMAIL, vec!["chosen@example.org".to_owned()]);
    let refreshed = federations(directory.clone().with_user(written_back, PASSWORD))
        .refresh(tx.as_ref(), &fixture.realm, changed)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        refreshed.email,
        Some(UserEmail {
            address: address("chosen@example.org"),
            verified: false,
        }),
        "the user's own address read back is not the directory's word"
    );
    let moved =
        person("1", "jane").with_attribute(attribute::EMAIL, vec!["moved@example.org".to_owned()]);
    let trusted = federations(directory.with_user(moved, PASSWORD))
        .refresh(tx.as_ref(), &fixture.realm, refreshed)
        .await
        .unwrap()
        .unwrap();
    assert!(
        trusted.email.is_some_and(|email| email.verified),
        "an address the directory changed is trusted"
    );
}

#[tokio::test]
async fn writable_providers_take_new_users_and_lose_deleted_ones() {
    let fixture = Fixture::new().await;
    let taking = fixture
        .provider("taking", |settings| LdapFederation {
            edit_mode: FederationEditMode::Writable,
            new_users: NewUsers::Provider,
            priority: 1,
            ..settings
        })
        .await;
    fixture
        .provider("read only", |settings| LdapFederation {
            new_users: NewUsers::Provider,
            priority: 0,
            ..settings
        })
        .await;
    let directory = FakeFederation::default();
    let writing = federations(directory.clone());
    let tx = fixture.tx().await;
    let new = User::new(
        UserId::generate(),
        fixture.realm.context(),
        username("newbie"),
        Timestamp::now(),
    );
    let adoption = writing
        .adopt(tx.as_ref(), &fixture.realm, &new)
        .await
        .unwrap()
        .unwrap();
    let adopted = adoption.adopted(new.clone());
    let created = [CREATED_PREFIX, "newbie"].concat();
    assert_eq!(
        adopted.origin,
        UserOrigin::Federated(FederationLink {
            provider: taking.id,
            external_id: created.clone(),
        }),
        "the first writable provider taking new users, past a read-only one"
    );
    let stored = tx.users().create(adopted).await.unwrap();
    writing
        .delete_user(tx.as_ref(), &fixture.realm, &stored)
        .await
        .unwrap();
    assert_eq!(
        directory.writes(),
        [
            FakeWrite::Created {
                external_id: created.clone(),
                username: "newbie".to_owned(),
            },
            FakeWrite::Deleted {
                external_id: created.clone(),
            },
        ]
    );
    adoption.withdraw().await;
    assert_eq!(
        directory.writes().last(),
        Some(&FakeWrite::Deleted {
            external_id: created
        }),
        "an adoption the realm does not keep is withdrawn without a transaction"
    );

    let realm_only = Fixture::new().await;
    realm_only
        .provider("writable", |settings| LdapFederation {
            edit_mode: FederationEditMode::Writable,
            ..settings
        })
        .await;
    let tx = realm_only.tx().await;
    let kept = writing
        .adopt(tx.as_ref(), &realm_only.realm, &new)
        .await
        .unwrap();
    assert!(kept.is_none(), "new users stay in the realm by default");
}

#[tokio::test]
async fn unsynced_users_with_a_realm_password_still_answer_to_their_directory() {
    let jane = username("jane");
    let fixture = Fixture::new().await;
    fixture
        .provider("directory", |settings| LdapFederation {
            edit_mode: FederationEditMode::Unsynced,
            ..settings
        })
        .await;
    let tx = fixture.tx().await;
    let present = FakeFederation::default().with_user(person("1", "jane"), PASSWORD);
    let imported = federations(present.clone())
        .import(
            tx.as_ref(),
            &fixture.realm,
            &[Lookup::Username(&jane)],
            Timestamp::now(),
        )
        .await
        .unwrap()
        .unwrap();
    let realm_password = (PASSWORD, true);
    assert_eq!(
        federations(present.clone())
            .authenticate(tx.as_ref(), &fixture.realm, &imported, realm_password)
            .await
            .unwrap(),
        None,
        "the realm checks the password of a user their directory still has"
    );
    let disabled =
        FakeFederation::default().with_user(person("1", "jane").with_enabled(false), PASSWORD);
    for (directory, why) in [
        (disabled, "disabled in the directory"),
        (FakeFederation::default(), "gone from the directory"),
    ] {
        assert_eq!(
            federations(directory)
                .authenticate(tx.as_ref(), &fixture.realm, &imported, realm_password)
                .await
                .unwrap(),
            Some(PasswordCheck::Invalid),
            "{why}"
        );
    }
    let unreachable = federations(present.unavailable("directory"))
        .authenticate(tx.as_ref(), &fixture.realm, &imported, realm_password)
        .await;
    assert_eq!(
        unreachable.err().map(|err| err.kind()),
        Some(FederationErrorKind::Unavailable)
    );
}
