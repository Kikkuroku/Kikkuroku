use kc_model::{
    Component, ComponentId, CustomComponent, FederationEditMode, FederationLink, LdapAttribute,
    LdapBind, LdapBindName, LdapConnection, LdapDn, LdapFederation, LdapScope, LdapUrl, LdapUsers,
    Secret, UserOrigin,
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
        .create(component("email", "ldap-mapper", "user-attribute").child_of(ldap.id))
        .await
        .unwrap();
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
