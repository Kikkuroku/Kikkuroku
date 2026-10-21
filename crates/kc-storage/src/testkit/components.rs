use kc_model::{Component, ComponentId, UserOrigin};

use super::{Fixture, assert_kind, parse};
use crate::{ComponentParent, ComponentQuery, ErrorKind, Store};

pub async fn components(store: &dyn Store) {
    let f = Fixture::new(store, "acme").await;
    let tx = f.tx(store).await;
    let components = tx.components();
    let component = |name: &str, provider_type: &str, provider: &str| {
        Component::new(
            ComponentId::generate(),
            f.realm,
            name,
            parse(provider_type),
            parse(provider),
        )
    };

    let key = components
        .create(component("rsa", "keys", "rsa-generated"))
        .await
        .unwrap();
    let ldap = components
        .create(component("ldap", "user-storage", "ldap"))
        .await
        .unwrap();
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

    let imported = tx
        .users()
        .create(
            f.user("ldap-user")
                .with_origin(UserOrigin::Federated(ldap.id)),
        )
        .await
        .unwrap();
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
    assert!(tx.users().get(f.realm, local.id).await.unwrap().is_some());
    assert!(components.get(f.realm, key.id).await.unwrap().is_some());
}
