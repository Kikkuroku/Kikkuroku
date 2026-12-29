use std::collections::BTreeSet;

use kc_model::authz::{DecisionStrategy, Policy, PolicyRule};
use kc_model::resource_server::{
    Enforcement, Protects, Resource, ResourcePermission, ResourceSelection, ResourceServer,
    ServerContext,
};
use kc_model::{
    ClientId, PolicyId, RealmId, ResourceId, ResourcePermissionId, ResourceScopeId, TenantContext,
    TenantId, Timestamp, UserId,
};
use proptest::prelude::*;

use super::*;

const ORDER_TYPE: &str = "urn:shop:resources:order";

/// A shop: `orders` (an order, with `view` and `delete`), `invoices` (with `view`) and
/// `reports` (no scopes); the policies `alice` (permits Alice) and `nobody`.
struct Shop {
    server: ServerContext,
    view: ResourceScopeId,
    delete: ResourceScopeId,
    orders: Resource,
    invoices: Resource,
    reports: Resource,
    alice: UserId,
    permits_alice: Policy,
    nobody: Policy,
}

impl Shop {
    fn new() -> Self {
        let server = ServerContext::new(
            TenantContext::new(TenantId::generate()).realm(RealmId::generate()),
            ClientId::generate(),
        );
        let (view, delete) = (ResourceScopeId::generate(), ResourceScopeId::generate());
        let resource =
            |name: &str| Resource::new(ResourceId::generate(), server, name.parse().unwrap());
        let alice = UserId::generate();
        let policy = |name: &str, users: BTreeSet<UserId>| {
            Policy::new(
                PolicyId::generate(),
                server.realm(),
                name.parse().unwrap(),
                PolicyRule::Users(users),
            )
            .with_owner(server.owner())
        };
        Self {
            server,
            view,
            delete,
            orders: resource("orders")
                .with_kind(ORDER_TYPE.parse().unwrap())
                .with_scopes([view, delete]),
            invoices: resource("invoices").with_scopes([view]),
            reports: resource("reports"),
            alice,
            permits_alice: policy("alice", BTreeSet::from([alice])),
            nobody: policy("nobody", BTreeSet::new()),
        }
    }

    fn permission(&self, protects: Protects, policies: &[&Policy]) -> ResourcePermission {
        ResourcePermission::new(
            ResourcePermissionId::generate(),
            self.server,
            "permission".parse().unwrap(),
            protects,
            policies.iter().map(|policy| policy.id),
        )
    }

    fn protection(
        &self,
        settings: ResourceServer,
        permissions: Vec<ResourcePermission>,
    ) -> Protection {
        Protection::compile(
            settings,
            [
                self.orders.clone(),
                self.invoices.clone(),
                self.reports.clone(),
            ],
            permissions,
            &[self.permits_alice.clone(), self.nobody.clone()],
        )
        .unwrap()
    }

    fn alice(&self) -> Identity {
        Identity::new(Timestamp::now()).with_user(self.alice)
    }
}

fn granted(resource: &Resource, scopes: &[ResourceScopeId]) -> Granted {
    Granted {
        resource: resource.id,
        scopes: scopes.iter().copied().collect(),
    }
}

fn enforcing(strategy: DecisionStrategy) -> ResourceServer {
    ResourceServer {
        strategy,
        ..ResourceServer::default()
    }
}

fn sorted(mut granted: Vec<Granted>) -> Vec<Granted> {
    granted.sort();
    granted
}

#[test]
fn enforcement_decides_access_no_permission_covers() {
    let shop = Shop::new();
    let identity = shop.alice();
    let enforcing = shop.protection(ResourceServer::default(), Vec::new());
    assert_eq!(enforcing.evaluate(&identity, &[]).granted(), []);
    let permissive = shop.protection(
        ResourceServer {
            enforcement: Enforcement::Permissive,
            ..ResourceServer::default()
        },
        Vec::new(),
    );
    let everything = sorted(vec![
        granted(&shop.orders, &[shop.view, shop.delete]),
        granted(&shop.invoices, &[shop.view]),
        granted(&shop.reports, &[]),
    ]);
    assert_eq!(
        sorted(permissive.evaluate(&identity, &[]).granted()),
        everything
    );
    let disabled = shop.protection(
        ResourceServer {
            enforcement: Enforcement::Disabled,
            ..ResourceServer::default()
        },
        vec![shop.permission(Protects::Resources(ResourceSelection::All), &[&shop.nobody])],
    );
    let evaluation = disabled.evaluate(&identity, &[]);
    assert_eq!(sorted(evaluation.granted()), everything);
    assert!(evaluation.resources.iter().all(|decision| match decision {
        ResourceDecision::Unscoped { access, .. } => access.reason == Reason::NotEnforced,
        ResourceDecision::Scoped { scopes, .. } => {
            scopes
                .values()
                .all(|access| access.reason == Reason::NotEnforced)
        }
    }));
}

#[test]
fn resource_permissions_cover_every_scope_and_scope_permissions_their_own() {
    let shop = Shop::new();
    let protection = shop.protection(
        ResourceServer::default(),
        vec![
            shop.permission(
                Protects::Resources(ResourceSelection::Only([shop.reports.id].into())),
                &[&shop.permits_alice],
            ),
            shop.permission(
                Protects::Scopes {
                    scopes: [shop.view].into(),
                    resources: ResourceSelection::All,
                },
                &[&shop.permits_alice],
            ),
        ],
    );
    assert_eq!(
        sorted(protection.evaluate(&shop.alice(), &[]).granted()),
        sorted(vec![
            granted(&shop.orders, &[shop.view]),
            granted(&shop.invoices, &[shop.view]),
            granted(&shop.reports, &[]),
        ])
    );
    let stranger = Identity::new(Timestamp::now()).with_user(UserId::generate());
    assert_eq!(protection.evaluate(&stranger, &[]).granted(), []);
}

#[test]
fn the_server_s_strategy_combines_the_permissions_covering_a_scope() {
    let shop = Shop::new();
    let permissions = vec![
        shop.permission(
            Protects::Resources(ResourceSelection::OfType(ORDER_TYPE.parse().unwrap())),
            &[&shop.permits_alice],
        ),
        shop.permission(
            Protects::Scopes {
                scopes: [shop.delete].into(),
                resources: ResourceSelection::All,
            },
            &[&shop.nobody],
        ),
    ];
    let asked = [Requested::Resource(shop.orders.id)];
    let unanimous = shop.protection(enforcing(DecisionStrategy::Unanimous), permissions.clone());
    assert_eq!(
        unanimous.evaluate(&shop.alice(), &asked).granted(),
        [granted(&shop.orders, &[shop.view])]
    );
    let affirmative = shop.protection(enforcing(DecisionStrategy::Affirmative), permissions);
    assert_eq!(
        affirmative.evaluate(&shop.alice(), &asked).granted(),
        [granted(&shop.orders, &[shop.view, shop.delete])]
    );
}

#[test]
fn requests_pick_resources_and_scopes() {
    let shop = Shop::new();
    let protection = shop.protection(
        ResourceServer {
            enforcement: Enforcement::Permissive,
            ..ResourceServer::default()
        },
        Vec::new(),
    );
    let identity = shop.alice();
    let decided =
        |requested: &[Requested]| sorted(protection.evaluate(&identity, requested).granted());
    assert_eq!(
        decided(&[Requested::ResourceScopes(
            shop.orders.id,
            [shop.delete].into()
        )]),
        [granted(&shop.orders, &[shop.delete])]
    );
    assert_eq!(
        decided(&[Requested::ResourceScopes(
            shop.invoices.id,
            [shop.delete].into()
        )]),
        [],
        "a resource asked for with none of its scopes"
    );
    assert_eq!(
        decided(&[Requested::Scopes([shop.view].into())]),
        sorted(vec![
            granted(&shop.orders, &[shop.view]),
            granted(&shop.invoices, &[shop.view]),
        ])
    );
    assert_eq!(
        decided(&[
            Requested::ResourceScopes(shop.orders.id, [shop.view].into()),
            Requested::ResourceScopes(shop.orders.id, [shop.delete].into()),
            Requested::Resource(ResourceId::generate()),
        ]),
        [granted(&shop.orders, &[shop.view, shop.delete])],
        "requests for one resource merge; unknown resources are left out"
    );
}

#[test]
fn decisions_name_each_permission_and_policy() {
    let shop = Shop::new();
    let missing = PolicyId::generate();
    let both = ResourcePermission {
        policies: [shop.permits_alice.id, missing].into(),
        ..shop.permission(Protects::Resources(ResourceSelection::All), &[])
    }
    .with_strategy(DecisionStrategy::Affirmative);
    let protection = shop.protection(ResourceServer::default(), vec![both.clone()]);
    let evaluation = protection.evaluate(&shop.alice(), &[Requested::Resource(shop.reports.id)]);
    assert_eq!(
        evaluation.resources,
        [ResourceDecision::Unscoped {
            resource: shop.reports.id,
            access: AccessDecision {
                decision: Decision::Permit,
                reason: Reason::Permissions(vec![PermissionDecision {
                    permission: both.id,
                    decision: Decision::Permit,
                    policies: [
                        (shop.permits_alice.id, Decision::Permit),
                        (missing, Decision::Deny),
                    ]
                    .into(),
                }]),
            },
        }]
    );
}

proptest! {
    #[test]
    fn only_what_was_asked_for_is_granted(
        enforcement in prop_oneof![
            Just(Enforcement::Enforcing),
            Just(Enforcement::Permissive),
            Just(Enforcement::Disabled),
        ],
        orders in any::<bool>(),
        view in any::<bool>(),
    ) {
        let shop = Shop::new();
        let protection = shop.protection(
            ResourceServer { enforcement, ..ResourceServer::default() },
            vec![shop.permission(Protects::Resources(ResourceSelection::All), &[&shop.permits_alice])],
        );
        let resource = if orders { &shop.orders } else { &shop.invoices };
        let scope = if view { shop.view } else { shop.delete };
        let asked = [Requested::ResourceScopes(resource.id, [scope].into())];
        let granted = protection.evaluate(&shop.alice(), &asked).granted();
        let only_asked = granted.iter().all(|granted| {
            granted.resource == resource.id && granted.scopes.iter().all(|granted| *granted == scope)
        });
        prop_assert!(only_asked);
    }
}
