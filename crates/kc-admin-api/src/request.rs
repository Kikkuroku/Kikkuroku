use std::collections::BTreeMap;
use std::marker::PhantomData;
use std::net::SocketAddr;

use axum::extract::{ConnectInfo, FromRequestParts, Path};
use axum::http::header::HOST;
use axum::http::request::Parts;
use chrono::Utc;
use futures::{StreamExt, TryStreamExt, stream};
use kc_core::Dispatch;
use kc_model::{
    AdminEvent, AdminOperation, AdminResource, EventId, Realm, RealmContext, RealmName, Timestamp,
};
use kc_storage::TenantTransaction;
use serde::Serialize;

use crate::auth::bearer::{Addressed, authenticate, bearer_token};
use crate::auth::{AdminAction, AdminActor, AdminArea, AdminTarget};
use crate::error::AdminError;
use crate::state::AdminState;
use crate::vocabulary::{param, separator};

/// The action a handler performs, checked before it runs.
pub(crate) trait Permission: Send + Sync + 'static {
    const ACTION: AdminAction;
}

macro_rules! permissions {
    ($($name:ident => $action:expr;)*) => {$(
        pub(crate) enum $name {}

        impl Permission for $name {
            const ACTION: AdminAction = $action;
        }
    )*};
}

permissions! {
    ViewRealm => AdminAction::View(AdminArea::Realm);
    ManageRealm => AdminAction::Manage(AdminArea::Realm);
    ViewClients => AdminAction::View(AdminArea::Clients);
    ManageClients => AdminAction::Manage(AdminArea::Clients);
    ViewUsers => AdminAction::View(AdminArea::Users);
    ManageUsers => AdminAction::Manage(AdminArea::Users);
    ViewEvents => AdminAction::View(AdminArea::Events);
    ManageEvents => AdminAction::Manage(AdminArea::Events);
}

/// An authenticated admin request allowed to perform `P` on the addressed realm, with a
/// transaction bound to the realm's tenant.
///
/// The caller is authenticated before the addressed tenant and realm are looked up, so
/// unauthenticated callers cannot tell which exist.
pub(crate) struct AdminRequest<P> {
    pub(crate) state: AdminState,
    /// May be disabled: admins manage disabled realms too.
    pub(crate) realm: Realm,
    pub(crate) tx: Box<dyn TenantTransaction>,
    pub(crate) actor: AdminActor,
    pub(crate) now: Timestamp,
    permission: PhantomData<fn() -> P>,
}

impl<P: Permission> FromRequestParts<AdminState> for AdminRequest<P> {
    type Rejection = AdminError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AdminState,
    ) -> Result<Self, Self::Rejection> {
        let Path(params) = Path::<BTreeMap<String, String>>::from_request_parts(parts, state)
            .await
            .map_err(|_| AdminError::not_found())?;
        let host = parts.headers.get(HOST).and_then(|host| host.to_str().ok());
        let tenant_name = state
            .tenancy()
            .tenant_name(host, &params)
            .ok_or_else(AdminError::not_found)?;
        let realm_name = params
            .get(param::REALM)
            .and_then(|realm| RealmName::parse(realm).ok())
            .ok_or_else(AdminError::not_found)?;
        let token = bearer_token(&parts.headers)?;
        let ip_address = parts
            .extensions
            .get::<ConnectInfo<SocketAddr>>()
            .map(|ConnectInfo(address)| address.ip());
        let now = Utc::now();
        let addressed = Addressed {
            tenant: &tenant_name,
            realm: &realm_name,
        };
        let actor = authenticate(state, addressed, token, now, ip_address).await?;
        let tenant = state
            .enabled_tenant(&tenant_name)
            .await?
            .ok_or_else(AdminError::not_found)?;
        let tx = state.store().begin(tenant.context()).await?;
        let realm = tx
            .realms()
            .get_by_name(&realm_name)
            .await?
            .ok_or_else(AdminError::not_found)?;
        let target = AdminTarget {
            realm: realm.context(),
        };
        state
            .authorizer()
            .authorize(&actor, P::ACTION, &target)
            .await?;
        Ok(Self {
            state: state.clone(),
            realm,
            tx,
            actor,
            now,
            permission: PhantomData,
        })
    }
}

impl<P> AdminRequest<P> {
    pub(crate) fn context(&self) -> RealmContext {
        self.realm.context()
    }

    /// The request after its realm changed; events are recorded under the new settings.
    #[must_use]
    pub(crate) fn with_realm(self, realm: Realm) -> Self {
        Self { realm, ..self }
    }

    /// Records `changes` as admin events, commits and then hands the events to listeners.
    pub(crate) async fn commit(
        self,
        changes: impl IntoIterator<Item = Change> + Send,
    ) -> Result<(), AdminError> {
        let Self {
            state,
            realm,
            tx,
            actor,
            now,
            ..
        } = self;
        let dispatches: Vec<Dispatch> = stream::iter(changes)
            .then(|change| {
                state
                    .events()
                    .record_admin(tx.as_ref(), &realm, change.event(&realm, &actor, now))
            })
            .try_collect()
            .await?;
        tx.commit().await?;
        for dispatch in dispatches {
            dispatch.send().await;
        }
        Ok(())
    }

    /// Ends a request that changed nothing.
    pub(crate) async fn close(self) -> Result<(), AdminError> {
        Ok(self.tx.rollback().await?)
    }
}

/// The resource path of the realm itself.
pub(crate) const REALM_PATH: [&str; 0] = [];

/// A change to record as an admin event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Change {
    operation: AdminOperation,
    resource: AdminResource,
    path: String,
    representation: Option<String>,
}

impl Change {
    /// `path` are the segments of the resource's path below the realm.
    pub(crate) fn new(
        operation: AdminOperation,
        resource: AdminResource,
        path: &[impl AsRef<str>],
    ) -> Self {
        Self {
            operation,
            resource,
            path: path
                .iter()
                .map(AsRef::as_ref)
                .collect::<Vec<&str>>()
                .join(separator::PATH),
            representation: None,
        }
    }

    pub(crate) fn create(resource: AdminResource, path: &[impl AsRef<str>]) -> Self {
        Self::new(AdminOperation::Create, resource, path)
    }

    pub(crate) fn update(resource: AdminResource, path: &[impl AsRef<str>]) -> Self {
        Self::new(AdminOperation::Update, resource, path)
    }

    pub(crate) fn delete(resource: AdminResource, path: &[impl AsRef<str>]) -> Self {
        Self::new(AdminOperation::Delete, resource, path)
    }

    pub(crate) fn action(resource: AdminResource, path: &[impl AsRef<str>]) -> Self {
        Self::new(AdminOperation::Action, resource, path)
    }

    #[must_use]
    pub(crate) fn with_representation(self, representation: &impl Serialize) -> Self {
        Self {
            representation: serde_json::to_string(representation).ok(),
            ..self
        }
    }

    fn event(self, realm: &Realm, actor: &AdminActor, time: Timestamp) -> AdminEvent {
        AdminEvent {
            id: EventId::generate(),
            tenant_id: realm.tenant_id,
            realm_id: realm.id,
            time,
            operation: self.operation,
            resource: self.resource,
            resource_path: self.path,
            representation: self.representation,
            actor: actor.event_actor(),
            error: None,
        }
    }
}
