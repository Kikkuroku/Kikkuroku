use std::collections::BTreeMap;
use std::future::Future;
use std::marker::PhantomData;
use std::net::SocketAddr;

use axum::extract::{ConnectInfo, FromRequestParts, Path};
use axum::http::header::HOST;
use axum::http::request::Parts;
use chrono::Utc;
use futures::{StreamExt, TryStreamExt, future, stream};
use kc_core::{Dispatch, Reference, StoredFacts, security_log};
use kc_model::validation::validated;
use kc_model::{
    AdminEvent, AdminOperation, AdminResource, AuthenticationMark, ClientAddress, EventId,
    EventKind, FieldPath, LoginEvent, Realm, RealmContext, RealmName, ResolvedTenant, Tenant,
    Timestamp, UserId,
};
use kc_openapi::Guard;
use kc_storage::TenantTransaction;
use serde::Serialize;

use crate::api::Requirement;
use crate::auth::bearer::{Addressed, authenticate, bearer_token};
use crate::auth::{
    AdminAction, AdminActor, AdminArea, AdminTarget, AuthorizationContext, RoleAuthorizer, step_up,
};
use crate::error::{AdminError, AdminErrorKind};
use crate::escalation;
use crate::state::{AdminState, Tenancy};
use crate::vocabulary::{param, separator};

/// What a handler does, checked before it runs.
pub(crate) trait Permission: Send + Sync + 'static {
    /// Each one is authorized.
    const ACTIONS: &'static [AdminAction];
    /// What the actions are authorized on: each action on each target.
    const TARGETS: &'static [Target] = &[Target::Scope];
    /// What the handler requires besides, of entities the path does not name.
    const ALSO: &'static [(AdminAction, Target)] = &[];
}

/// How a request is addressed and authorized, as the API documents it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Addressing {
    /// One realm, by tokens of the realm or of an admin realm reaching it.
    Realm,
    /// One organization of a realm; its admins may act on it too.
    Organization,
    /// A tenant as a whole, by tokens of its or the system tenant's admin realm.
    Tenant,
    /// Every tenant, through the system tenant, by operators.
    Installation,
}

impl<P: Permission> Guard for AdminRequest<P> {
    type Requirement = Requirement;
    const REQUIREMENT: Requirement = Requirement {
        actions: P::ACTIONS,
        addressing: match P::TARGETS {
            [Target::Organization, ..] => Addressing::Organization,
            _ => Addressing::Realm,
        },
        targets: P::TARGETS,
        also: P::ALSO,
    };
}

impl<P: Permission> Guard for TenantRequest<P, Tenant> {
    type Requirement = Requirement;
    const REQUIREMENT: Requirement = Requirement {
        actions: P::ACTIONS,
        addressing: Addressing::Tenant,
        targets: P::TARGETS,
        also: P::ALSO,
    };
}

impl<P: Permission> Guard for TenantRequest<P, Installation> {
    type Requirement = Requirement;
    const REQUIREMENT: Requirement = Requirement {
        actions: P::ACTIONS,
        addressing: Addressing::Installation,
        targets: P::TARGETS,
        also: P::ALSO,
    };
}

/// What a permission's actions are authorized on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Target {
    /// The addressed realm or tenant.
    Scope,
    /// The organization the path names, within the addressed realm; its admins may act on it.
    Organization,
    /// The user the path names; fine-grained permissions may allow acting on it.
    User,
    /// The group the path names; fine-grained permissions may allow acting on it.
    Group,
    /// The client the path names; fine-grained permissions may allow acting on it.
    Client,
}

impl Target {
    /// The target within `scope` that `params`, the path's captures, name.
    pub(crate) fn resolve(
        self,
        scope: AdminTarget,
        params: &BTreeMap<String, String>,
    ) -> Result<AdminTarget, AdminError> {
        match self {
            Self::Scope => Some(scope),
            Self::Organization => {
                named(params, param::ORGANIZATION).and_then(|id| scope.organization(id))
            }
            Self::User => named(params, param::USER).and_then(|id| scope.user(id)),
            Self::Group => named(params, param::GROUP).and_then(|id| scope.group(id)),
            Self::Client => named(params, param::CLIENT).and_then(|id| scope.client(id)),
        }
        .ok_or_else(AdminError::not_found)
    }
}

/// The id the path parameter `name` holds, if it is one.
fn named<T: std::str::FromStr>(params: &BTreeMap<String, String>, name: &str) -> Option<T> {
    params.get(name).and_then(|id| id.parse().ok())
}

macro_rules! permissions {
    ($(
        $name:ident => [$($action:expr),+] $(on $($target:ident),+)?
            $(and $also:expr => $entity:ident)?;
    )*) => {$(
        pub(crate) enum $name {}

        impl Permission for $name {
            const ACTIONS: &'static [AdminAction] = &[$($action),+];
            $(const TARGETS: &'static [Target] = &[$(Target::$target),+];)?
            $(const ALSO: &'static [(AdminAction, Target)] = &[($also, Target::$entity)];)?
        }
    )*};
}

permissions! {
    ViewRealm => [AdminAction::View(AdminArea::Realm)];
    ManageRealm => [AdminAction::Manage(AdminArea::Realm)];
    ViewClients => [AdminAction::View(AdminArea::Clients)];
    ManageClients => [AdminAction::Manage(AdminArea::Clients)];
    QueryUsers => [AdminAction::Query(AdminArea::Users)];
    QueryGroups => [AdminAction::QueryGroups];
    ViewUsers => [AdminAction::View(AdminArea::Users)];
    ManageUsers => [AdminAction::Manage(AdminArea::Users)];
    ViewEvents => [AdminAction::View(AdminArea::Events)];
    ManageEvents => [AdminAction::Manage(AdminArea::Events)];
    ViewRealms => [AdminAction::View(AdminArea::Realms)];
    ManageRealms => [AdminAction::Manage(AdminArea::Realms)];
    AdministerRealm => [AdminAction::Administer];
    ViewOrganizations => [AdminAction::View(AdminArea::Organizations)];
    EvaluateAdminPermissions => [
        AdminAction::View(AdminArea::Realm),
        AdminAction::View(AdminArea::Users)
    ];
    ViewIdentityProviders => [AdminAction::View(AdminArea::IdentityProviders)];
    ManageIdentityProviders => [AdminAction::Manage(AdminArea::IdentityProviders)];
    ManageOrganizations => [AdminAction::Manage(AdminArea::Organizations)];
    ViewUser => [AdminAction::View(AdminArea::Users)] on User;
    ManageUser => [AdminAction::Manage(AdminArea::Users)] on User;
    Impersonate => [AdminAction::Impersonate] on User;
    MapUserRoles => [AdminAction::MapRoles] on User;
    ViewGroup => [AdminAction::View(AdminArea::Users)] on Group;
    ManageGroup => [AdminAction::Manage(AdminArea::Users)] on Group;
    MapGroupRoles => [AdminAction::MapRoles] on Group;
    ManageMembership => [AdminAction::ManageMembership] on Group, User;
    ViewClient => [AdminAction::View(AdminArea::Clients)] on Client;
    ManageClient => [AdminAction::Manage(AdminArea::Clients)] on Client;
    PreviewTokens => [AdminAction::View(AdminArea::Clients)] on Client
        and AdminAction::View(AdminArea::Users) => User;
    ViewOrganization => [AdminAction::View(AdminArea::Organizations)] on Organization;
    ManageOrganization => [AdminAction::Manage(AdminArea::Organizations)] on Organization;
    ViewTenants => [AdminAction::View(AdminArea::Tenants)];
    ManageTenants => [AdminAction::Manage(AdminArea::Tenants)];
    ManageOrganizationUsers => [
        AdminAction::Manage(AdminArea::Organizations),
        AdminAction::Manage(AdminArea::Users)
    ] on Organization;
}

/// Nothing beyond a token that reaches the addressed realm.
pub(crate) enum Caller {}

impl Permission for Caller {
    const ACTIONS: &'static [AdminAction] = &[];
}

/// What an admin request addresses. Every scope goes through the same pipeline: the caller is
/// authenticated before anything is looked up (so unauthenticated callers cannot tell which
/// tenants and realms exist), then the scope is loaded within its tenant's transaction and the
/// action is authorized on its target.
pub(crate) trait Scope: Sized + Send {
    /// The realm whose own tokens may address the scope; tokens of the tenant's and of the
    /// system tenant's admin realms always may.
    fn issuing_realm(params: &BTreeMap<String, String>, tenancy: &dyn Tenancy)
    -> Option<RealmName>;

    /// The addressed scope within its tenant.
    fn load(
        tx: &dyn TenantTransaction,
        tenant: &Tenant,
        params: &BTreeMap<String, String>,
        tenancy: &dyn Tenancy,
    ) -> impl Future<Output = Result<Self, AdminError>> + Send;

    fn target(&self) -> AdminTarget;
}

/// One realm, named by the path; may be disabled, admins manage disabled realms too.
impl Scope for Realm {
    fn issuing_realm(params: &BTreeMap<String, String>, _: &dyn Tenancy) -> Option<RealmName> {
        params
            .get(param::REALM)
            .and_then(|realm| RealmName::parse(realm).ok())
    }

    async fn load(
        tx: &dyn TenantTransaction,
        _: &Tenant,
        params: &BTreeMap<String, String>,
        _: &dyn Tenancy,
    ) -> Result<Self, AdminError> {
        let name = params
            .get(param::REALM)
            .and_then(|realm| RealmName::parse(realm).ok())
            .ok_or_else(AdminError::not_found)?;
        tx.realms()
            .get_by_name(&name)
            .await?
            .ok_or_else(AdminError::not_found)
    }

    fn target(&self) -> AdminTarget {
        AdminTarget::Realm(self.context())
    }
}

/// A whole tenant; only its admin realm's and the system's tokens reach it.
impl Scope for Tenant {
    fn issuing_realm(_: &BTreeMap<String, String>, tenancy: &dyn Tenancy) -> Option<RealmName> {
        Some(tenancy.admin_realm().clone())
    }

    fn load(
        _: &dyn TenantTransaction,
        tenant: &Tenant,
        _: &BTreeMap<String, String>,
        _: &dyn Tenancy,
    ) -> impl Future<Output = Result<Self, AdminError>> + Send {
        std::future::ready(Ok(tenant.clone()))
    }

    fn target(&self) -> AdminTarget {
        AdminTarget::Tenant(self.context())
    }
}

/// The installation, addressed through the system tenant; only operators reach it.
#[derive(Debug, Clone)]
pub(crate) struct Installation(Tenant);

impl Scope for Installation {
    fn issuing_realm(_: &BTreeMap<String, String>, tenancy: &dyn Tenancy) -> Option<RealmName> {
        Some(tenancy.admin_realm().clone())
    }

    fn load(
        _: &dyn TenantTransaction,
        tenant: &Tenant,
        _: &BTreeMap<String, String>,
        tenancy: &dyn Tenancy,
    ) -> impl Future<Output = Result<Self, AdminError>> + Send {
        std::future::ready(
            (tenant.name == *tenancy.system_tenant())
                .then(|| Self(tenant.clone()))
                .ok_or_else(AdminError::not_found),
        )
    }

    fn target(&self) -> AdminTarget {
        AdminTarget::Installation
    }
}

impl From<Installation> for Tenant {
    fn from(Installation(tenant): Installation) -> Self {
        tenant
    }
}

/// What authorized a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Authority {
    /// The actor's admin roles, or its administration of the addressed organization.
    Roles,
    /// Fine-grained permissions, or whatever else the configured authorizer allows.
    Permissions,
}

impl Authority {
    fn of(actor: &AdminActor, actions: &[AdminAction], targets: &[AdminTarget]) -> Self {
        let by_roles = targets.iter().all(|target| {
            actions
                .iter()
                .all(|action| RoleAuthorizer::decide(actor, *action, target).is_ok())
        });
        if by_roles {
            Self::Roles
        } else {
            Self::Permissions
        }
    }
}

/// A request allowed to perform `P` on the scope `S`, with a transaction of its tenant.
struct Authorized<S> {
    state: AdminState,
    tenant: Tenant,
    scope: S,
    tx: Box<dyn TenantTransaction>,
    actor: AdminActor,
    authority: Authority,
    now: Timestamp,
}

/// Fails unless `actor` may perform every one of `actions` on every one of `targets`, guards
/// included; answers what allowed it.
pub(crate) async fn allowed(
    state: &AdminState,
    tx: &dyn TenantTransaction,
    actor: &AdminActor,
    actions: &[AdminAction],
    targets: &[AdminTarget],
    now: Timestamp,
) -> Result<Authority, AdminError> {
    let facts = StoredFacts(tx);
    let context = AuthorizationContext {
        facts: &facts,
        at: now,
    };
    future::try_join_all(targets.iter().flat_map(|target| {
        actions.iter().map(move |action| {
            state
                .authorizer()
                .authorize(actor, *action, target, context)
        })
    }))
    .await?;
    future::try_join_all(
        targets
            .iter()
            .map(|target| escalation::check(tx, actor, actions, target, now)),
    )
    .await?;
    Ok(Authority::of(actor, actions, targets))
}

async fn authorized<P: Permission, S: Scope>(
    parts: &mut Parts,
    state: &AdminState,
) -> Result<Authorized<S>, AdminError> {
    let Path(params) = Path::<BTreeMap<String, String>>::from_request_parts(parts, state)
        .await
        .map_err(|_| AdminError::not_found())?;
    let host = parts.headers.get(HOST).and_then(|host| host.to_str().ok());
    let address = state
        .tenancy()
        .tenant_address(host, &params)
        .ok_or_else(AdminError::not_found)?;
    let ip_address = match parts.extensions.get::<ClientAddress>() {
        Some(client) => client.ip(),
        None => ConnectInfo::<SocketAddr>::from_request_parts(parts, state)
            .await
            .ok()
            .map(|ConnectInfo(address)| address.ip()),
    };
    let token = bearer_token(&parts.headers)?;
    let issuing_realm =
        S::issuing_realm(&params, state.tenancy()).ok_or_else(AdminError::not_found)?;
    let now = Utc::now();
    let resolved = parts
        .extensions
        .get::<ResolvedTenant>()
        .and_then(|resolved| resolved.for_address(&address))
        .cloned();
    let tenant = match resolved {
        Some(tenant) => Some(tenant),
        None => state.enabled_tenant(&address).await?,
    };
    let addressed = Addressed {
        tenant: tenant.as_ref(),
        realm: &issuing_realm,
    };
    let actor = authenticate(state, addressed, token, now, ip_address).await?;
    security_log::record_actor(&actor.user_id);
    if let Some(mark) = parts.extensions.get::<AuthenticationMark>() {
        mark.set();
    }
    let tenant = tenant.ok_or_else(AdminError::not_found)?;
    let tx = state.store().begin(tenant.context()).await?;
    let scope = S::load(tx.as_ref(), &tenant, &params, state.tenancy()).await?;
    let targets = P::TARGETS
        .iter()
        .map(|target| target.resolve(scope.target(), &params))
        .collect::<Result<Vec<_>, _>>()?;
    let authority = allowed(state, tx.as_ref(), &actor, P::ACTIONS, &targets, now).await?;
    step_up::check(&actor, P::ACTIONS)?;
    Ok(Authorized {
        state: state.clone(),
        tenant,
        scope,
        tx,
        actor,
        authority,
        now,
    })
}

/// An authenticated admin request allowed to perform `P` on the addressed realm, with a
/// transaction bound to the realm's tenant.
pub(crate) struct AdminRequest<P> {
    pub(crate) state: AdminState,
    pub(crate) tenant: Tenant,
    /// May be disabled: admins manage disabled realms too.
    pub(crate) realm: Realm,
    pub(crate) tx: Box<dyn TenantTransaction>,
    pub(crate) actor: AdminActor,
    pub(crate) authority: Authority,
    pub(crate) now: Timestamp,
    permission: PhantomData<fn() -> P>,
}

impl<P: Permission> FromRequestParts<AdminState> for AdminRequest<P> {
    type Rejection = AdminError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AdminState,
    ) -> Result<Self, Self::Rejection> {
        let Authorized {
            state,
            tenant,
            scope,
            tx,
            actor,
            authority,
            now,
        } = authorized::<P, Realm>(parts, state).await?;
        Ok(Self {
            state,
            tenant,
            realm: scope,
            tx,
            actor,
            authority,
            now,
            permission: PhantomData,
        })
    }
}

/// An authenticated admin request allowed to perform `P` on the addressed tenant as a whole (or,
/// through the system tenant, on the installation), with a transaction bound to it.
pub(crate) struct TenantRequest<P, S = Tenant> {
    pub(crate) state: AdminState,
    pub(crate) tenant: Tenant,
    pub(crate) tx: Box<dyn TenantTransaction>,
    pub(crate) actor: AdminActor,
    pub(crate) now: Timestamp,
    permission: PhantomData<fn() -> (P, S)>,
}

/// An operator's request on the installation's tenants.
pub(crate) type OperatorRequest<P> = TenantRequest<P, Installation>;

impl<P: Permission, S: Scope + Into<Tenant> + 'static> FromRequestParts<AdminState>
    for TenantRequest<P, S>
{
    type Rejection = AdminError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AdminState,
    ) -> Result<Self, Self::Rejection> {
        let Authorized {
            state,
            scope,
            tx,
            actor,
            now,
            ..
        } = authorized::<P, S>(parts, state).await?;
        Ok(Self {
            state,
            tenant: scope.into(),
            tx,
            actor,
            now,
            permission: PhantomData,
        })
    }
}

impl<P, S> TenantRequest<P, S> {
    /// Records `changes` as admin events of the tenant's admin realm, under its event settings,
    /// commits and then hands the events to listeners. A tenant without an admin realm records
    /// nothing.
    pub(crate) async fn commit(
        self,
        changes: impl IntoIterator<Item = Change> + Send,
    ) -> Result<(), AdminError> {
        let Self {
            state,
            tx,
            actor,
            now,
            ..
        } = self;
        let admin_realm = tx
            .realms()
            .get_by_name(state.tenancy().admin_realm())
            .await?;
        let recording = Recording {
            state: &state,
            actor: &actor,
            now,
        };
        let dispatches = match &admin_realm {
            Some(realm) => recording.record(tx.as_ref(), realm, changes).await?,
            None => Vec::new(),
        };
        commit_and_dispatch(tx, dispatches).await
    }

    /// Ends a request that changed nothing.
    pub(crate) async fn close(self) -> Result<(), AdminError> {
        Ok(self.tx.rollback().await?)
    }
}

impl<P> AdminRequest<P> {
    pub(crate) fn context(&self) -> RealmContext {
        self.realm.context()
    }

    /// Fails with a field error at the place of every reference the realm does not hold.
    pub(crate) async fn known(&self, named: Vec<(FieldPath, Reference)>) -> Result<(), AdminError>
    where
        P: Sync,
    {
        let unknown = kc_core::unknown(self.tx.as_ref(), self.context(), named).await?;
        Ok(validated((), unknown)?)
    }

    /// Fails unless the actor may also perform `actions` on `target`, as checked before the
    /// handler ran.
    pub(crate) async fn require(
        &self,
        actions: &[AdminAction],
        target: AdminTarget,
    ) -> Result<(), AdminError> {
        self.permitted(actions, target).await?;
        step_up::check(&self.actor, actions)
    }

    /// Whether the actor may also perform `actions` on `target`; fails only when that cannot
    /// be decided. A pending step-up does not count, since the answer only shapes what the
    /// request shows.
    pub(crate) async fn may(
        &self,
        actions: &[AdminAction],
        target: AdminTarget,
    ) -> Result<bool, AdminError> {
        match self.permitted(actions, target).await {
            Ok(()) => Ok(true),
            Err(error) if error.kind() == AdminErrorKind::Forbidden => Ok(false),
            Err(error) => Err(error),
        }
    }

    /// Fails unless the actor may also view the user `user`, whom the path does not name.
    pub(crate) async fn may_view(&self, user: UserId) -> Result<(), AdminError> {
        let target = AdminTarget::User {
            realm: self.context(),
            user,
        };
        self.require(&[AdminAction::View(AdminArea::Users)], target)
            .await
    }

    async fn permitted(
        &self,
        actions: &[AdminAction],
        target: AdminTarget,
    ) -> Result<(), AdminError> {
        allowed(
            &self.state,
            self.tx.as_ref(),
            &self.actor,
            actions,
            &[target],
            self.now,
        )
        .await
        .map(|_| ())
    }

    /// The issuer identifier of the request's realm, as in its tokens.
    pub(crate) fn issuer(&self) -> String {
        self.state.tenancy().issuer(&self.tenant, &self.realm.name)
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
        self.commit_with(changes, Vec::new()).await
    }

    /// Like [`AdminRequest::commit`], also recording `events` as login events of the realm.
    pub(crate) async fn commit_with(
        self,
        changes: impl IntoIterator<Item = Change> + Send,
        events: Vec<LoginEvent>,
    ) -> Result<(), AdminError> {
        let Self {
            state,
            realm,
            tx,
            actor,
            now,
            ..
        } = self;
        let recording = Recording {
            state: &state,
            actor: &actor,
            now,
        };
        let admin_events = recording.record(tx.as_ref(), &realm, changes).await?;
        let login_events: Vec<Dispatch> = stream::iter(events)
            .then(|event| state.events().record_login(tx.as_ref(), &realm, event))
            .try_collect()
            .await?;
        commit_and_dispatch(tx, admin_events.into_iter().chain(login_events).collect()).await
    }

    /// A login event of the request's realm about `user`, happening now.
    pub(crate) fn user_event(&self, kind: EventKind, user: UserId) -> LoginEvent {
        LoginEvent::new(EventId::generate(), self.context(), kind, self.now).for_user(user)
    }

    /// Ends a request that changed nothing.
    pub(crate) async fn close(self) -> Result<(), AdminError> {
        Ok(self.tx.rollback().await?)
    }
}

/// Who records admin events, and when.
struct Recording<'a> {
    state: &'a AdminState,
    actor: &'a AdminActor,
    now: Timestamp,
}

impl Recording<'_> {
    /// Stores `changes` as admin events of `realm` within `tx`, as far as its settings say.
    async fn record(
        &self,
        tx: &dyn TenantTransaction,
        realm: &Realm,
        changes: impl IntoIterator<Item = Change> + Send,
    ) -> Result<Vec<Dispatch>, AdminError> {
        Ok(stream::iter(changes)
            .then(|change| {
                self.state.events().record_admin(
                    tx,
                    realm,
                    change.event(realm, self.actor, self.now),
                )
            })
            .try_collect()
            .await?)
    }
}

/// Commits `tx`, then hands the recorded events to their listeners.
async fn commit_and_dispatch(
    tx: Box<dyn TenantTransaction>,
    dispatches: Vec<Dispatch>,
) -> Result<(), AdminError> {
    tx.commit().await?;
    for dispatch in dispatches {
        dispatch.send().await;
    }
    Ok(())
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
