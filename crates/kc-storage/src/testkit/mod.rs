//! Conformance suite every storage backend must pass:
//! `kc_storage::conformance_tests!(MyStore::new());` or, when setup is async,
//! `kc_storage::conformance_tests!(async fresh_store());`. The expression must yield a fresh,
//! empty store and is evaluated once per test.

#![allow(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::string_slice,
    clippy::missing_panics_doc,
    clippy::panic,
    clippy::too_many_lines,
    clippy::unwrap_used,
    reason = "conformance scenarios assert by panicking and read best as one story"
)]

mod authentication_sessions;
mod authz;
mod brokering;
mod clients;
mod components;
mod ephemeral;
mod events;
mod extensions;
mod flows;
mod groups;
mod jobs;
mod keys;
mod organizations;
mod outbox;
mod realms;
mod resource_servers;
mod roles;
mod sessions;
mod tenancy;
mod theme_images;
mod tokens;
mod transactions;
mod tree_moves;
mod users;

use std::fmt::Debug;
use std::str::FromStr;

use chrono::{TimeZone, Utc};
use kc_model::{
    Client, ClientId, ClientScope, ClientScopeId, Group, GroupId, IdentityProvider,
    IdentityProviderId, OidcProviderConfig, Organization, OrganizationId,
    ProviderClientAuthentication, Realm, RealmContext, RealmId, Role, RoleId, Secret, Tenant,
    TenantContext, TenantId, Timestamp, User, UserId,
};

pub use self::authentication_sessions::*;
pub use self::authz::*;
pub use self::brokering::*;
pub use self::clients::*;
pub use self::components::*;
pub use self::ephemeral::*;
pub use self::events::*;
pub use self::extensions::*;
pub use self::flows::*;
pub use self::groups::*;
pub use self::jobs::*;
pub use self::keys::*;
pub use self::organizations::*;
pub use self::outbox::*;
pub use self::realms::*;
pub use self::resource_servers::*;
pub use self::roles::*;
pub use self::sessions::*;
pub use self::tenancy::*;
pub use self::theme_images::*;
pub use self::tokens::*;
pub use self::transactions::*;
pub use self::tree_moves::*;
pub use self::users::*;
use crate::{ErrorKind, StorageError, StorageResult, Store, TenantTransaction};

#[macro_export]
macro_rules! conformance_tests {
    (async $store:expr) => {
        $crate::conformance_tests!(@all (async $store));
    };
    ($store:expr) => {
        $crate::conformance_tests!(@all ($store));
    };
    (@all $store:tt) => {
        $crate::conformance_tests!(@each $store;
            tenant_crud,
            tenant_domains,
            tenant_isolation,
            commit_and_rollback,
            concurrent_writers_conflict,
            guarded_transactions_take_turns,
            job_leases,
            concurrent_lease_takers_conflict,
            instance_reports,
            storage_clock,
            realm_crud_and_cascade,
            clients,
            client_scopes,
            roles,
            role_supervision,
            groups,
            group_ancestors,
            concurrent_group_moves_close_no_cycle,
            concurrent_component_moves_close_no_cycle,
            users,
            user_queries,
            memberships_in_bulk,
            role_mappings_in_bulk,
            user_relations_in_bulk,
            user_relations_and_cascade,
            credentials,
            webauthn_credential_ids,
            identity_providers_and_federated_identities,
            grants_owned_by_identity_providers,
            grants_owned_by_federation_providers,
            organizations,
            organization_invitations,
            authentication_flows,
            required_actions,
            components,
            extensions,
            user_profile_round_trips,
            acr_mappings_round_trip,
            localized_texts,
            theme_images,
            client_initial_access,
            revoked_tokens,
            realm_keys,
            user_sessions,
            session_listings,
            client_sessions,
            single_use_entries,
            login_failures,
            login_events,
            admin_events,
            admin_event_resource_paths,
            event_listings,
            authentication_sessions,
            policies,
            admin_permissions,
            resource_scopes,
            resources,
            resource_server_policies,
            resource_permissions,
            resource_server_cascade,
            outgoing_emails,
            outgoing_events,
        );
    };
    (@each (async $store:expr); $($test:ident),* $(,)?) => {$(
        #[::tokio::test]
        async fn $test() {
            let store = $store.await;
            $crate::testkit::$test(&store).await;
        }
    )*};
    (@each ($store:expr); $($test:ident),* $(,)?) => {$(
        #[::tokio::test]
        async fn $test() {
            let store = $store;
            $crate::testkit::$test(&store).await;
        }
    )*};
}

/// Whole seconds, so values round-trip through any backend unchanged.
fn at() -> Timestamp {
    Utc.with_ymd_and_hms(2026, 1, 1, 12, 0, 0)
        .single()
        .expect("valid timestamp")
}

fn parse<T>(raw: &str) -> T
where
    T: FromStr,
    T::Err: Debug,
{
    raw.parse().expect("valid test value")
}

/// Every page of a keyset listing, each fetched after the last entry of the one before; the
/// listing ends with a page shorter than the first.
async fn pages<T, P>(
    position: impl Fn(&T) -> P,
    fetch: impl AsyncFn(Option<P>) -> Vec<T>,
) -> Vec<Vec<T>> {
    let first = fetch(None).await;
    let size = first.len();
    let mut pages = vec![first];
    while let Some(last) = pages
        .last()
        .filter(|page| page.len() == size && size > 0)
        .and_then(|page| page.last())
    {
        let next = fetch(Some(position(last))).await;
        if next.is_empty() {
            break;
        }
        pages.push(next);
    }
    pages
}

#[track_caller]
fn expect_err<T: Debug>(result: StorageResult<T>) -> StorageError {
    match result {
        Ok(value) => panic!("expected an error, got Ok({value:?})"),
        Err(err) => err,
    }
}

#[track_caller]
fn assert_kind<T: Debug>(result: StorageResult<T>, kind: ErrorKind) {
    let err = expect_err(result);
    assert_eq!(err.kind(), kind, "unexpected error: {err}");
}

async fn create_tenant(store: &dyn Store, name: &str) -> Tenant {
    let sys = store.begin_system().await.expect("begin system");
    let tenant = sys
        .tenants()
        .create(Tenant::new(TenantId::generate(), parse(name), at()))
        .await
        .expect("create tenant");
    sys.commit().await.expect("commit");
    tenant
}

/// A tenant with one committed realm named `main`.
struct Fixture {
    tenant: TenantContext,
    realm: RealmContext,
}

impl Fixture {
    async fn new(store: &dyn Store, tenant_name: &str) -> Self {
        let tenant = create_tenant(store, tenant_name).await.context();
        let tx = store.begin(tenant).await.expect("begin");
        let realm = tx
            .realms()
            .create(Realm::new(RealmId::generate(), tenant, parse("main")))
            .await
            .expect("create realm");
        tx.commit().await.expect("commit");
        Self {
            tenant,
            realm: realm.context(),
        }
    }

    async fn tx(&self, store: &dyn Store) -> Box<dyn TenantTransaction> {
        store.begin(self.tenant).await.expect("begin")
    }

    fn user(&self, username: &str) -> User {
        User::new(UserId::generate(), self.realm, parse(username), at())
    }

    fn client(&self, client_id: &str) -> Client {
        Client::new(ClientId::generate(), self.realm, parse(client_id))
    }

    fn scope(&self, name: &str) -> ClientScope {
        ClientScope::new(ClientScopeId::generate(), self.realm, parse(name))
    }

    fn realm_role(&self, name: &str) -> Role {
        Role::realm_role(RoleId::generate(), self.realm, parse(name))
    }

    fn group(&self, name: &str) -> Group {
        Group::new(GroupId::generate(), self.realm, parse(name))
    }

    fn subgroup(parent: &Group, name: &str) -> Group {
        Group::child_of(parent, GroupId::generate(), parse(name))
    }

    fn provider(&self, alias: &str) -> IdentityProvider {
        IdentityProvider::new(
            IdentityProviderId::generate(),
            self.realm,
            parse(alias),
            OidcProviderConfig::new(
                format!("https://{alias}.example"),
                parse("realm-client"),
                ProviderClientAuthentication::ClientSecretBasic {
                    secret: Secret::new("secret"),
                },
            )
            .into(),
        )
    }

    fn organization(&self, name: &str, alias: &str) -> Organization {
        Organization::new(OrganizationId::generate(), self.realm, name, parse(alias))
    }
}
