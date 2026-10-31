use std::collections::BTreeSet;

use kc_model::authz::{AdminPermission, DecisionStrategy, Grant, Policy, PolicyRule, Targets};
use kc_model::resource_server::{
    Protects, Resource, ResourcePermission, ResourceScope, ResourceSelection, ServerContext,
};
use kc_model::{
    AdminPermissionId, PolicyId, Realm, RealmId, ResourceId, ResourcePermissionId, ResourceScopeId,
};

use super::{Fixture, assert_kind, parse};
use crate::{ErrorKind, Store, TenantTransaction};

mod names {
    pub(super) const TENANT: &str = "acme";
    pub(super) const OTHER_REALM: &str = "other";
    pub(super) const SHOP: &str = "shop";
    pub(super) const BILLING: &str = "billing";
    pub(super) const VIEW: &str = "view";
    pub(super) const DELETE: &str = "delete";
    pub(super) const ORDERS: &str = "orders";
    pub(super) const INVOICES: &str = "invoices";
    pub(super) const ORDER_TYPE: &str = "urn:shop:resources:order";
    pub(super) const ORDERS_URI: &str = "/api/orders/*";
    pub(super) const CLERKS: &str = "clerks";
    pub(super) const AUDITORS: &str = "auditors";
    pub(super) const BOTH: &str = "both";
    pub(super) const VIEW_ORDERS: &str = "view orders";
    pub(super) const DELETE_ANYTHING: &str = "delete anything";
}

/// The resource server `client_id` of the fixture's realm, created within `tx`.
async fn server(f: &Fixture, tx: &dyn TenantTransaction, client_id: &str) -> ServerContext {
    let client = tx.clients().create(f.client(client_id)).await.unwrap();
    ServerContext::new(f.realm, client.id)
}

fn scope(server: ServerContext, name: &str) -> ResourceScope {
    ResourceScope::new(ResourceScopeId::generate(), server, parse(name))
}

fn resource(server: ServerContext, name: &str) -> Resource {
    Resource::new(ResourceId::generate(), server, parse(name))
}

fn server_policy(server: ServerContext, name: &str) -> Policy {
    Policy::new(
        PolicyId::generate(),
        server.realm(),
        parse(name),
        PolicyRule::Users(BTreeSet::new()),
    )
    .with_owner(server.owner())
}

pub async fn resource_scopes(store: &dyn Store) {
    use names::{BILLING, DELETE, OTHER_REALM, SHOP, TENANT, VIEW};

    let f = Fixture::new(store, TENANT).await;
    let tx = f.tx(store).await;
    let scopes = tx.resource_scopes();
    let shop = server(&f, tx.as_ref(), SHOP).await;
    let billing = server(&f, tx.as_ref(), BILLING).await;

    let view = scopes.create(scope(shop, VIEW)).await.unwrap();
    let delete = scopes.create(scope(shop, DELETE)).await.unwrap();
    assert_kind(scopes.create(scope(shop, VIEW)).await, ErrorKind::Duplicate);
    let billing_view = scopes.create(scope(billing, VIEW)).await.unwrap();
    assert_kind(
        scopes
            .create(scope(
                ServerContext::new(f.realm, kc_model::ClientId::generate()),
                VIEW,
            ))
            .await,
        ErrorKind::InvalidReference,
    );
    let names = |found: Vec<ResourceScope>| {
        found
            .into_iter()
            .map(|s| s.name.to_string())
            .collect::<Vec<_>>()
    };
    assert_eq!(names(scopes.list(shop).await.unwrap()), [DELETE, VIEW]);
    assert_eq!(names(scopes.list(billing).await.unwrap()), [VIEW]);
    assert_eq!(scopes.get(shop, view.id).await.unwrap(), Some(view.clone()));
    assert_eq!(scopes.get(billing, view.id).await.unwrap(), None);
    assert_eq!(
        scopes.get_by_name(shop, &parse(DELETE)).await.unwrap(),
        Some(delete.clone())
    );

    let shown = scopes
        .update(ResourceScope {
            display_name: Some("View".to_owned()),
            ..view.clone()
        })
        .await
        .unwrap();
    assert_eq!(scopes.get(shop, view.id).await.unwrap(), Some(shown));
    assert_kind(
        scopes
            .update(ResourceScope {
                name: parse(DELETE),
                ..view.clone()
            })
            .await,
        ErrorKind::Duplicate,
    );
    assert_kind(
        scopes
            .update(ResourceScope {
                server: billing.server(),
                ..view.clone()
            })
            .await,
        ErrorKind::NotFound,
    );

    let orders = tx
        .resources()
        .create(resource(shop, names::ORDERS).with_scopes([view.id, delete.id]))
        .await
        .unwrap();
    assert!(scopes.delete(shop, delete.id).await.unwrap());
    assert!(!scopes.delete(shop, delete.id).await.unwrap());
    assert!(!scopes.delete(shop, billing_view.id).await.unwrap());
    assert_eq!(
        tx.resources()
            .get(shop, orders.id)
            .await
            .unwrap()
            .map(|r| r.scopes),
        Some(BTreeSet::from([view.id])),
        "a deleted scope leaves the resources"
    );

    let other = tx
        .realms()
        .create(Realm::new(
            RealmId::generate(),
            f.tenant,
            parse(OTHER_REALM),
        ))
        .await
        .unwrap()
        .context();
    let elsewhere = ServerContext::new(other, shop.server());
    assert_eq!(scopes.get(elsewhere, view.id).await.unwrap(), None);
    assert_eq!(scopes.list(elsewhere).await.unwrap(), []);
}

pub async fn resources(store: &dyn Store) {
    use names::{BILLING, INVOICES, ORDER_TYPE, ORDERS, ORDERS_URI, SHOP, TENANT, VIEW};

    let f = Fixture::new(store, TENANT).await;
    let tx = f.tx(store).await;
    let resources = tx.resources();
    let shop = server(&f, tx.as_ref(), SHOP).await;
    let billing = server(&f, tx.as_ref(), BILLING).await;
    let view = tx
        .resource_scopes()
        .create(scope(shop, VIEW))
        .await
        .unwrap();
    let billing_view = tx
        .resource_scopes()
        .create(scope(billing, VIEW))
        .await
        .unwrap();

    let orders = resources
        .create(
            resource(shop, ORDERS)
                .with_kind(parse(ORDER_TYPE))
                .with_uris([parse(ORDERS_URI)])
                .with_scopes([view.id]),
        )
        .await
        .unwrap();
    assert_eq!(
        resources.get(shop, orders.id).await.unwrap(),
        Some(orders.clone())
    );
    assert_kind(
        resources.create(resource(shop, ORDERS)).await,
        ErrorKind::Duplicate,
    );
    assert_kind(
        resources
            .create(resource(shop, INVOICES).with_scopes([billing_view.id]))
            .await,
        ErrorKind::InvalidReference,
    );
    let invoices = resources.create(resource(shop, INVOICES)).await.unwrap();
    resources.create(resource(billing, ORDERS)).await.unwrap();
    let names = |found: Vec<Resource>| {
        found
            .into_iter()
            .map(|r| r.name.to_string())
            .collect::<Vec<_>>()
    };
    assert_eq!(
        names(resources.list(shop).await.unwrap()),
        [INVOICES, ORDERS]
    );
    assert_eq!(
        resources.get_by_name(shop, &parse(ORDERS)).await.unwrap(),
        Some(orders.clone())
    );
    assert_eq!(resources.get(billing, orders.id).await.unwrap(), None);

    let scoped = resources
        .update(invoices.clone().with_scopes([view.id]))
        .await
        .unwrap();
    assert_eq!(
        resources.get(shop, invoices.id).await.unwrap(),
        Some(scoped)
    );
    assert_kind(
        resources
            .update(invoices.clone().with_scopes([billing_view.id]))
            .await,
        ErrorKind::InvalidReference,
    );
    assert_kind(
        resources
            .update(Resource {
                name: parse(ORDERS),
                ..invoices.clone()
            })
            .await,
        ErrorKind::Duplicate,
    );
    assert_kind(
        resources
            .update(Resource {
                server: billing.server(),
                ..invoices.clone()
            })
            .await,
        ErrorKind::NotFound,
    );
    assert!(resources.delete(shop, invoices.id).await.unwrap());
    assert!(!resources.delete(shop, invoices.id).await.unwrap());
    assert_eq!(names(resources.list(shop).await.unwrap()), [ORDERS]);
}

pub async fn resource_server_policies(store: &dyn Store) {
    use names::{AUDITORS, BILLING, BOTH, CLERKS, SHOP, TENANT};

    let f = Fixture::new(store, TENANT).await;
    let tx = f.tx(store).await;
    let policies = tx.policies();
    let shop = server(&f, tx.as_ref(), SHOP).await;
    let billing = server(&f, tx.as_ref(), BILLING).await;
    let realm_clerks = policies
        .create(Policy::new(
            PolicyId::generate(),
            f.realm,
            parse(CLERKS),
            PolicyRule::Users(BTreeSet::new()),
        ))
        .await
        .unwrap();

    let clerks = policies.create(server_policy(shop, CLERKS)).await.unwrap();
    let auditors = policies
        .create(server_policy(shop, AUDITORS))
        .await
        .unwrap();
    policies
        .create(server_policy(billing, CLERKS))
        .await
        .unwrap();
    assert_kind(
        policies.create(server_policy(shop, CLERKS)).await,
        ErrorKind::Duplicate,
    );
    assert_kind(
        policies
            .create(server_policy(
                ServerContext::new(f.realm, kc_model::ClientId::generate()),
                CLERKS,
            ))
            .await,
        ErrorKind::InvalidReference,
    );
    let aggregate = |members: BTreeSet<PolicyId>| PolicyRule::Aggregate {
        policies: members,
        strategy: DecisionStrategy::Affirmative,
    };
    assert_kind(
        policies
            .create(Policy {
                rule: aggregate(BTreeSet::from([clerks.id, realm_clerks.id])),
                ..server_policy(shop, BOTH)
            })
            .await,
        ErrorKind::InvalidReference,
    );
    let both = policies
        .create(Policy {
            rule: aggregate(BTreeSet::from([clerks.id, auditors.id])),
            ..server_policy(shop, BOTH)
        })
        .await
        .unwrap();

    let names = |found: Vec<Policy>| {
        found
            .into_iter()
            .map(|p| p.name.to_string())
            .collect::<Vec<_>>()
    };
    assert_eq!(
        names(policies.list(f.realm, shop.owner()).await.unwrap()),
        [AUDITORS, BOTH, CLERKS]
    );
    assert_eq!(
        names(policies.list(f.realm, billing.owner()).await.unwrap()),
        [CLERKS]
    );
    assert_eq!(
        names(
            policies
                .list(f.realm, kc_model::authz::PolicyOwner::Realm)
                .await
                .unwrap()
        ),
        [CLERKS]
    );
    assert_eq!(
        policies.get(f.realm, shop.owner(), both.id).await.unwrap(),
        Some(both.clone())
    );
    assert_eq!(
        policies
            .get(f.realm, billing.owner(), both.id)
            .await
            .unwrap(),
        None
    );
    assert_kind(
        policies
            .update(Policy {
                owner: billing.owner(),
                ..clerks.clone()
            })
            .await,
        ErrorKind::NotFound,
    );
    assert_kind(
        tx.admin_permissions()
            .create(AdminPermission::new(
                AdminPermissionId::generate(),
                f.realm,
                parse(names::VIEW_ORDERS),
                Grant::Users {
                    targets: Targets::All,
                    access: BTreeSet::new(),
                },
                [clerks.id],
            ))
            .await,
        ErrorKind::InvalidReference,
    );

    assert_kind(
        policies.delete(f.realm, shop.owner(), clerks.id).await,
        ErrorKind::Constraint,
    );
    assert!(
        !policies
            .delete(f.realm, billing.owner(), both.id)
            .await
            .unwrap()
    );
    assert!(
        policies
            .delete(f.realm, shop.owner(), both.id)
            .await
            .unwrap()
    );
    assert!(
        policies
            .delete(f.realm, shop.owner(), clerks.id)
            .await
            .unwrap()
    );
}

pub async fn resource_permissions(store: &dyn Store) {
    use names::{
        BILLING, CLERKS, DELETE, DELETE_ANYTHING, ORDER_TYPE, ORDERS, SHOP, TENANT, VIEW,
        VIEW_ORDERS,
    };

    let f = Fixture::new(store, TENANT).await;
    let tx = f.tx(store).await;
    let permissions = tx.resource_permissions();
    let shop = server(&f, tx.as_ref(), SHOP).await;
    let billing = server(&f, tx.as_ref(), BILLING).await;
    let view = tx
        .resource_scopes()
        .create(scope(shop, VIEW))
        .await
        .unwrap();
    let delete = tx
        .resource_scopes()
        .create(scope(shop, DELETE))
        .await
        .unwrap();
    let orders = tx
        .resources()
        .create(resource(shop, ORDERS).with_scopes([view.id, delete.id]))
        .await
        .unwrap();
    let clerks = tx
        .policies()
        .create(server_policy(shop, CLERKS))
        .await
        .unwrap();
    let billing_clerks = tx
        .policies()
        .create(server_policy(billing, CLERKS))
        .await
        .unwrap();
    let permission = |name: &str, protects, policies: &[PolicyId]| {
        ResourcePermission::new(
            ResourcePermissionId::generate(),
            shop,
            parse(name),
            protects,
            policies.iter().copied(),
        )
    };
    let viewing_orders = Protects::Resources(ResourceSelection::Only(BTreeSet::from([orders.id])));
    let deleting = Protects::Scopes {
        scopes: BTreeSet::from([delete.id]),
        resources: ResourceSelection::OfType(parse(ORDER_TYPE)),
    };

    let viewing = permissions
        .create(permission(
            VIEW_ORDERS,
            viewing_orders.clone(),
            &[clerks.id],
        ))
        .await
        .unwrap();
    assert_kind(
        permissions
            .create(permission(
                VIEW_ORDERS,
                viewing_orders.clone(),
                &[clerks.id],
            ))
            .await,
        ErrorKind::Duplicate,
    );
    assert_kind(
        permissions
            .create(permission(
                DELETE_ANYTHING,
                deleting.clone(),
                &[billing_clerks.id],
            ))
            .await,
        ErrorKind::InvalidReference,
    );
    let deleting = permissions
        .create(permission(DELETE_ANYTHING, deleting, &[clerks.id]))
        .await
        .unwrap();
    let names = |found: Vec<ResourcePermission>| {
        found
            .into_iter()
            .map(|p| p.name.to_string())
            .collect::<Vec<_>>()
    };
    assert_eq!(
        names(permissions.list(shop).await.unwrap()),
        [DELETE_ANYTHING, VIEW_ORDERS]
    );
    assert_eq!(permissions.list(billing).await.unwrap(), []);
    assert_eq!(
        permissions.get(shop, deleting.id).await.unwrap(),
        Some(deleting.clone())
    );

    let affirmative = permissions
        .update(viewing.clone().with_strategy(DecisionStrategy::Affirmative))
        .await
        .unwrap();
    assert_eq!(
        permissions.get(shop, viewing.id).await.unwrap(),
        Some(affirmative)
    );
    assert_kind(
        permissions
            .update(ResourcePermission {
                policies: BTreeSet::from([billing_clerks.id]),
                ..viewing.clone()
            })
            .await,
        ErrorKind::InvalidReference,
    );
    assert_kind(
        permissions
            .update(ResourcePermission {
                name: parse(DELETE_ANYTHING),
                ..viewing.clone()
            })
            .await,
        ErrorKind::Duplicate,
    );
    assert_kind(
        permissions
            .update(ResourcePermission {
                server: billing.server(),
                ..viewing.clone()
            })
            .await,
        ErrorKind::NotFound,
    );

    assert!(tx.resources().delete(shop, orders.id).await.unwrap());
    assert!(tx.resource_scopes().delete(shop, delete.id).await.unwrap());
    assert_eq!(
        permissions
            .get(shop, viewing.id)
            .await
            .unwrap()
            .map(|p| p.protects),
        Some(viewing_orders),
        "deleting what a permission protects leaves the permission"
    );
    assert!(permissions.delete(shop, deleting.id).await.unwrap());
    assert!(!permissions.delete(shop, deleting.id).await.unwrap());
    assert_eq!(names(permissions.list(shop).await.unwrap()), [VIEW_ORDERS]);
}

pub async fn resource_server_cascade(store: &dyn Store) {
    use names::{BILLING, CLERKS, ORDERS, SHOP, TENANT, VIEW, VIEW_ORDERS};

    let f = Fixture::new(store, TENANT).await;
    let tx = f.tx(store).await;
    let shop = server(&f, tx.as_ref(), SHOP).await;
    let billing = server(&f, tx.as_ref(), BILLING).await;
    for server in [shop, billing] {
        let view = tx
            .resource_scopes()
            .create(scope(server, VIEW))
            .await
            .unwrap();
        tx.resources()
            .create(resource(server, ORDERS).with_scopes([view.id]))
            .await
            .unwrap();
        let clerks = tx
            .policies()
            .create(server_policy(server, CLERKS))
            .await
            .unwrap();
        tx.resource_permissions()
            .create(ResourcePermission::new(
                ResourcePermissionId::generate(),
                server,
                parse(VIEW_ORDERS),
                Protects::Resources(ResourceSelection::All),
                [clerks.id],
            ))
            .await
            .unwrap();
    }
    tx.commit().await.unwrap();

    let tx = f.tx(store).await;
    assert!(tx.clients().delete(f.realm, shop.server()).await.unwrap());
    assert_eq!(tx.resource_scopes().list(shop).await.unwrap(), []);
    assert_eq!(tx.resources().list(shop).await.unwrap(), []);
    assert_eq!(tx.resource_permissions().list(shop).await.unwrap(), []);
    assert_eq!(tx.policies().list(f.realm, shop.owner()).await.unwrap(), []);
    assert_eq!(tx.resources().list(billing).await.unwrap().len(), 1);
    assert_eq!(
        tx.resource_permissions().list(billing).await.unwrap().len(),
        1
    );
    assert_eq!(
        tx.policies()
            .list(f.realm, billing.owner())
            .await
            .unwrap()
            .len(),
        1
    );
    tx.commit().await.unwrap();

    let tx = f.tx(store).await;
    assert!(tx.realms().delete(f.realm).await.unwrap());
    assert_eq!(tx.resources().list(billing).await.unwrap(), []);
    assert_eq!(tx.resource_scopes().list(billing).await.unwrap(), []);
    assert_eq!(tx.resource_permissions().list(billing).await.unwrap(), []);
    tx.commit().await.unwrap();
}
