use std::collections::BTreeSet;

use kc_model::{
    Component, ComponentId, CustomComponent, FederationEditMode, FederationLink, GrantOwner,
    GroupEntries, GroupMember, LdapAttribute, LdapBind, LdapBindName, LdapConnection, LdapDn,
    LdapFederation, LdapMapper, LdapMembership, LdapScope, LdapUrl, LdapUsers, MembershipEdits,
    MembershipSource, MembershipTarget, NamePattern, NameRule, Nesting, RoleId, Secret, Selection,
    UserId, UserOrigin,
};

use super::{Fixture, assert_kind, parse};
use crate::{ComponentParent, ComponentQuery, ErrorKind, Store};

/// A writable provider of the users under `ou=people`, binding with a password.
fn ldap_federation() -> LdapFederation {
    let attribute = |name: &str| LdapAttribute::parse(name).unwrap();
    LdapFederation {
        edit_mode: FederationEditMode::Writable,
        trust_email: true,
        ..LdapFederation::new(
            LdapConnection::new(
                vec![LdapUrl::parse("ldaps://directory.example").unwrap()],
                LdapBind::Simple {
                    name: LdapBindName::parse(r"EXAMPLE\realm").unwrap(),
                    password: Secret::new("bind-secret"),
                },
            ),
            LdapUsers {
                dn: LdapDn::parse("ou=people,dc=example").unwrap(),
                scope: LdapScope::Subtree,
                object_classes: vec![attribute("inetOrgPerson")],
                filter: Some("(employeeType=staff)".to_owned()),
                username_attribute: attribute("uid"),
                rdn_attribute: attribute("uid"),
                uuid_attribute: attribute("entryUUID"),
            },
        )
    }
}

pub async fn components(store: &dyn Store) {
    let f = Fixture::new(store, "acme").await;
    let tx = f.tx(store).await;
    let components = tx.components();
    let component = |name: &str, provider_type: &str, provider: &str| {
        Component::new(
            ComponentId::generate(),
            f.realm,
            name,
            CustomComponent::new(parse(provider_type), parse(provider)),
        )
    };

    let key = components
        .create(component("rsa", "keys", "rsa-generated"))
        .await
        .unwrap();
    let ldap = components
        .create(Component::new(
            ComponentId::generate(),
            f.realm,
            "ldap",
            ldap_federation(),
        ))
        .await
        .unwrap();
    assert_eq!(
        components.get(f.realm, ldap.id).await.unwrap().as_ref(),
        Some(&ldap)
    );
    let mapper = components
        .create(
            Component::new(
                ComponentId::generate(),
                f.realm,
                "email",
                LdapMapper::Attribute {
                    attribute: parse("email"),
                    ldap_attribute: LdapAttribute::parse("mail").unwrap(),
                },
            )
            .child_of(ldap.id),
        )
        .await
        .unwrap();
    assert_eq!(
        components.get(f.realm, mapper.id).await.unwrap().as_ref(),
        Some(&mapper)
    );
    let membership = components
        .create(
            Component::new(
                ComponentId::generate(),
                f.realm,
                "roles",
                LdapMapper::Membership(Box::new(LdapMembership {
                    source: MembershipSource::GroupEntries(GroupEntries {
                        dn: LdapDn::parse("ou=groups,dc=example").unwrap(),
                        scope: LdapScope::Subtree,
                        object_classes: vec![LdapAttribute::parse("group").unwrap()],
                        member_attribute: LdapAttribute::parse("member").unwrap(),
                        member: GroupMember::Dn,
                        name_attribute: LdapAttribute::parse("cn").unwrap(),
                        nesting: Nesting::Transitive,
                    }),
                    rules: vec![
                        NameRule::Exact {
                            name: "APP_keyusers_GS".to_owned(),
                            target: "KeyUser".to_owned(),
                        },
                        NameRule::Pattern {
                            pattern: NamePattern::parse(r"APP_(?P<role>\w+)_GS").unwrap(),
                            template: "${role}".to_owned(),
                        },
                    ],
                    target: MembershipTarget::ClientRole {
                        client: parse("app"),
                    },
                    selection: Selection::First,
                    edits: MembershipEdits::Directory,
                })),
            )
            .child_of(ldap.id),
        )
        .await
        .unwrap();
    assert_eq!(
        components
            .get(f.realm, membership.id)
            .await
            .unwrap()
            .as_ref(),
        Some(&membership)
    );
    components.delete(f.realm, membership.id).await.unwrap();
    assert_kind(
        components
            .create(component("orphan", "keys", "rsa").child_of(ComponentId::generate()))
            .await,
        ErrorKind::InvalidReference,
    );

    let keys = ComponentQuery {
        provider_type: Some(parse("keys")),
        ..ComponentQuery::default()
    };
    assert_eq!(
        components.list(f.realm, &keys).await.unwrap(),
        std::slice::from_ref(&key)
    );
    let federations = ComponentQuery {
        provider_type: Some(parse(ldap.provider_type())),
        ..ComponentQuery::default()
    };
    assert_eq!(
        components.list(f.realm, &federations).await.unwrap(),
        std::slice::from_ref(&ldap)
    );
    let top = ComponentQuery {
        parent: ComponentParent::Realm,
        ..ComponentQuery::default()
    };
    assert_eq!(components.list(f.realm, &top).await.unwrap().len(), 2);
    let children = ComponentQuery {
        parent: ComponentParent::Component(ldap.id),
        ..ComponentQuery::default()
    };
    assert_eq!(
        components.list(f.realm, &children).await.unwrap(),
        std::slice::from_ref(&mapper)
    );
    assert_kind(
        components.update(ldap.clone().child_of(mapper.id)).await,
        ErrorKind::Constraint,
    );

    let link = FederationLink {
        provider: ldap.id,
        external_id: "entry-uuid-1".to_owned(),
    };
    let imported = tx
        .users()
        .create(
            f.user("ldap-user")
                .with_origin(UserOrigin::Federated(link.clone())),
        )
        .await
        .unwrap();
    assert_eq!(
        tx.users().get_federated(f.realm, &link).await.unwrap(),
        Some(imported.clone())
    );
    assert_kind(
        tx.users()
            .create(
                f.user("ldap-twin")
                    .with_origin(UserOrigin::Federated(link.clone())),
            )
            .await,
        ErrorKind::Duplicate,
    );
    let elsewhere = FederationLink {
        external_id: "entry-uuid-2".to_owned(),
        ..link.clone()
    };
    assert_eq!(
        tx.users().get_federated(f.realm, &elsewhere).await.unwrap(),
        None
    );
    let local = tx.users().create(f.user("local")).await.unwrap();
    assert!(components.delete(f.realm, ldap.id).await.unwrap());
    assert!(components.get(f.realm, mapper.id).await.unwrap().is_none());
    assert!(
        tx.users()
            .get(f.realm, imported.id)
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        tx.users().get_federated(f.realm, &link).await.unwrap(),
        None
    );
    assert!(tx.users().get(f.realm, local.id).await.unwrap().is_some());
    assert!(components.get(f.realm, key.id).await.unwrap().is_some());
}

/// Role grants and group memberships a federation provider owns: replacing them grants what
/// is missing and revokes only what it owns, a missing role, group or provider changes nothing,
/// and deleting the provider leaves them without an owner.
pub async fn grants_owned_by_federation_providers(store: &dyn Store) {
    let f = Fixture::new(store, "acme").await;
    let tx = f.tx(store).await;
    let realm = f.realm;
    let users = tx.users();
    let provider = tx
        .components()
        .create(Component::new(
            ComponentId::generate(),
            realm,
            "directory",
            ldap_federation(),
        ))
        .await
        .unwrap();
    let owner = GrantOwner::Federation {
        provider: provider.id,
    };
    let user = users.create(f.user("jane")).await.unwrap();
    let role = |name: &str| {
        let tx = &tx;
        let role = f.realm_role(name);
        async move { tx.roles().create(role).await.unwrap().id }
    };
    let (reader, editor, admin) = (
        role("reader").await,
        role("editor").await,
        role("admin").await,
    );
    let staff = tx.groups().create(f.group("staff")).await.unwrap().id;
    let leads = tx.groups().create(f.group("leads")).await.unwrap().id;

    users.grant_role(realm, user.id, admin).await.unwrap();
    users
        .replace_owned_roles(
            realm,
            user.id,
            &owner,
            &BTreeSet::from([reader, editor, admin]),
        )
        .await
        .unwrap();
    assert_eq!(
        users.role_mappings(realm, user.id).await.unwrap(),
        BTreeSet::from([reader, editor, admin])
    );
    users
        .replace_owned_roles(realm, user.id, &owner, &BTreeSet::from([reader]))
        .await
        .unwrap();
    assert_eq!(
        users.role_mappings(realm, user.id).await.unwrap(),
        BTreeSet::from([reader, admin]),
        "a grant held before stays with its owner"
    );
    assert_kind(
        users
            .replace_owned_roles(
                realm,
                user.id,
                &owner,
                &BTreeSet::from([RoleId::generate()]),
            )
            .await,
        ErrorKind::InvalidReference,
    );
    let unknown = GrantOwner::Federation {
        provider: ComponentId::generate(),
    };
    assert_kind(
        users
            .replace_owned_roles(realm, user.id, &unknown, &BTreeSet::from([editor]))
            .await,
        ErrorKind::InvalidReference,
    );
    assert_kind(
        users
            .replace_owned_roles(realm, UserId::generate(), &owner, &BTreeSet::new())
            .await,
        ErrorKind::NotFound,
    );
    assert_eq!(
        users.role_mappings(realm, user.id).await.unwrap(),
        BTreeSet::from([reader, admin])
    );

    users
        .replace_owned_groups(realm, user.id, &owner, &BTreeSet::from([staff, leads]))
        .await
        .unwrap();
    users
        .replace_owned_groups(realm, user.id, &owner, &BTreeSet::from([leads]))
        .await
        .unwrap();
    assert_eq!(
        users.group_memberships(realm, user.id).await.unwrap(),
        BTreeSet::from([leads])
    );
    assert!(
        users
            .leave_group_through(realm, user.id, leads, &owner)
            .await
            .unwrap()
    );
    users
        .join_group_through(realm, user.id, staff, &owner)
        .await
        .unwrap();

    assert!(tx.components().delete(realm, provider.id).await.unwrap());
    let successor = tx
        .components()
        .create(Component::new(
            ComponentId::generate(),
            realm,
            "successor",
            ldap_federation(),
        ))
        .await
        .unwrap();
    users
        .replace_owned_roles(
            realm,
            user.id,
            &GrantOwner::Federation {
                provider: successor.id,
            },
            &BTreeSet::new(),
        )
        .await
        .unwrap();
    assert_eq!(
        users.role_mappings(realm, user.id).await.unwrap(),
        BTreeSet::from([reader, admin]),
        "a deleted provider's grants have no owner"
    );
    assert_eq!(
        users.group_memberships(realm, user.id).await.unwrap(),
        BTreeSet::from([staff])
    );
    tx.commit().await.unwrap();
}
