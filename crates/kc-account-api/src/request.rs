use std::collections::{BTreeMap, BTreeSet};
use std::marker::PhantomData;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use axum::extract::{ConnectInfo, FromRequestParts, Path};
use axum::http::HeaderMap;
use axum::http::header::{AUTHORIZATION, HOST};
use axum::http::request::Parts;
use chrono::{TimeDelta, Utc};
use futures::{StreamExt, TryStreamExt, future, stream};
use kc_core::{Dispatch, EventPublisher, effective_roles, security_log};
use kc_crypto::KeyRing;
use kc_model::vocabulary::account;
use kc_model::{
    AuthenticationLevel, Client, ClientAddress, ClientIdentifier, EventId, EventKind, LoginEvent,
    Realm, RealmName, ResolvedTenant, RoleContainer, Tenant, TenantAddress, Timestamp, User,
    UserSession, SessionOrigin,
};
use kc_oidc::endpoint::{ActiveToken, EndpointContext, active_access_token};
use kc_oidc::vocabulary::{scheme, separator};
use kc_oidc::{GrantedScopes, Issuer, MapperRegistry, ScopeRequest, granted_roles};
use kc_openapi::Guard;
use kc_storage::TenantTransaction;

use crate::cors::AllowedOrigins;
use crate::error::AccountError;
use crate::openapi::Requirement;
use crate::role::AccountRole;
use crate::state::AccountState;
use crate::vocabulary::param;

/// Whether an operation needs a recent and strong enough authentication, as the realm's
/// account settings say.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StepUp {
    Never,
    /// For the requests the operation finds sensitive ([`AccountRequest::step_up`]).
    WhenSensitive,
    Required,
}

/// What an operation needs: one of its roles, and a step-up when it is sensitive.
pub(crate) trait Permission: Send + Sync + 'static {
    const ROLES: &'static [AccountRole];
    const STEP_UP: StepUp;
}

/// Reading the account.
#[derive(Debug)]
pub(crate) struct ViewProfile;

impl Permission for ViewProfile {
    const ROLES: &'static [AccountRole] = &[AccountRole::ManageAccount, AccountRole::ViewProfile];
    const STEP_UP: StepUp = StepUp::Never;
}

/// Changing the account.
#[derive(Debug)]
pub(crate) struct ManageAccount;

impl Permission for ManageAccount {
    const ROLES: &'static [AccountRole] = &[AccountRole::ManageAccount];
    const STEP_UP: StepUp = StepUp::Never;
}

/// Changing the profile; a new e-mail address needs a step-up.
#[derive(Debug)]
pub(crate) struct ManageProfile;

impl Permission for ManageProfile {
    const ROLES: &'static [AccountRole] = &[AccountRole::ManageAccount];
    const STEP_UP: StepUp = StepUp::WhenSensitive;
}

/// Ending sessions; ending another than the token's own needs a step-up.
#[derive(Debug)]
pub(crate) struct EndSessions;

impl Permission for EndSessions {
    const ROLES: &'static [AccountRole] = &[AccountRole::ManageAccount];
    const STEP_UP: StepUp = StepUp::WhenSensitive;
}

/// Unlinking an identity provider, a way to sign in.
#[derive(Debug)]
pub(crate) struct UnlinkAccount;

impl Permission for UnlinkAccount {
    const ROLES: &'static [AccountRole] = &[AccountRole::ManageAccount];
    const STEP_UP: StepUp = StepUp::Required;
}

/// Removing a credential.
#[derive(Debug)]
pub(crate) struct RemoveCredential;

impl Permission for RemoveCredential {
    const ROLES: &'static [AccountRole] = &[AccountRole::ManageAccount];
    const STEP_UP: StepUp = StepUp::Required;
}

/// Deleting the account.
#[derive(Debug)]
pub(crate) struct DeleteAccount;

impl Permission for DeleteAccount {
    const ROLES: &'static [AccountRole] = &[AccountRole::DeleteAccount];
    const STEP_UP: StepUp = StepUp::Required;
}

/// A request of a user on their own account, carrying an active access token their realm
/// issued for the account API (audience `account`) with one of `P`'s roles; the transaction
/// is the request's.
pub(crate) struct AccountRequest<P> {
    pub(crate) realm: Realm,
    pub(crate) tx: Box<dyn TenantTransaction>,
    pub(crate) user: User,
    /// The client the token was issued to.
    pub(crate) client: Client,
    pub(crate) token: ActiveToken,
    pub(crate) now: Timestamp,
    issuer: String,
    keys: Arc<KeyRing>,
    ip_address: Option<IpAddr>,
    events: EventPublisher,
    permission: PhantomData<P>,
}

impl<P: Permission> Guard for AccountRequest<P> {
    type Requirement = Requirement;
    const REQUIREMENT: Requirement = Requirement {
        roles: P::ROLES,
        step_up: P::STEP_UP,
    };
}

impl<P: Permission> FromRequestParts<AccountState> for AccountRequest<P> {
    type Rejection = AccountError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AccountState,
    ) -> Result<Self, Self::Rejection> {
        let Path(path) = Path::<BTreeMap<String, String>>::from_request_parts(parts, state)
            .await
            .map_err(|_| AccountError::not_found())?;
        let token = bearer_token(&parts.headers)?;
        let tenant = tenant(state, parts, &path).await?;
        let tx = state.store().begin(tenant.context()).await?;
        let realm = path
            .get(param::REALM)
            .and_then(|name| RealmName::parse(name).ok())
            .ok_or_else(AccountError::not_found)?;
        let realm = tx
            .realms()
            .get_by_name(&realm)
            .await?
            .filter(|realm| realm.enabled)
            .ok_or_else(AccountError::not_found)?;
        let account = tx
            .clients()
            .get_by_client_id(realm.context(), &account_client_id())
            .await?
            .filter(|client| client.enabled)
            .ok_or_else(AccountError::not_found)?;
        let now = Utc::now();
        let issuer = state.realms().issuer(&tenant, &realm.name);
        let keys = state.keys().key_ring(tx.as_ref(), realm.context()).await?;
        let ctx = EndpointContext {
            tx: tx.as_ref(),
            realm: &realm,
            issuer: Issuer {
                url: &issuer,
                keys: &keys,
                now,
            },
            registry: state.mappers(),
        };
        let token = active_access_token(&ctx, token).await?;
        security_log::record_actor(&token.user.id);
        if !token.claims.aud.contains(account::CLIENT_ID) || token.user.is_service_account() {
            return Err(AccountError::invalid_token());
        }
        if let Some(origins) = parts.extensions.get::<AllowedOrigins>() {
            origins.allow(&token.client);
        }
        let roles = account_roles(tx.as_ref(), &realm, &account, &token).await?;
        if !P::ROLES.iter().any(|role| roles.contains(role)) {
            return Err(AccountError::forbidden());
        }
        if P::STEP_UP == StepUp::Required {
            stepped_up(&realm, &token, now)?;
        }
        let ip_address = match parts.extensions.get::<ClientAddress>() {
            Some(client) => client.ip(),
            None => ConnectInfo::<SocketAddr>::from_request_parts(parts, state)
                .await
                .ok()
                .map(|ConnectInfo(address)| address.ip()),
        };
        Ok(Self {
            user: token.user.clone(),
            client: token.client.clone(),
            token,
            realm,
            tx,
            now,
            issuer,
            keys,
            ip_address,
            events: state.events().clone(),
            permission: PhantomData,
        })
    }
}

impl<P> AccountRequest<P> {
    /// Ends a request that changed nothing.
    pub(crate) async fn close(self) -> Result<(), AccountError> {
        Ok(self.tx.rollback().await?)
    }

    /// Fails with a step-up challenge unless the token's session reached `level` within the
    /// realm's reauthentication time.
    pub(crate) fn require_level(&self, level: AuthenticationLevel) -> Result<(), AccountError> {
        let realm = &self.realm;
        let max_age = realm.account.reauthentication;
        if holds(self.session(), level, max_age, self.now) {
            return Ok(());
        }
        let wanted = realm
            .account
            .level
            .as_ref()
            .and_then(|acr| realm.acr_levels.level_of(acr))
            .map_or(level, |required| required.max(level));
        Err(AccountError::insufficient_authentication(
            max_age,
            Some(&realm.acr_levels.reaching(wanted)),
        ))
    }

    /// The OpenID endpoints' view of the request's realm.
    pub(crate) fn endpoint<'a>(&'a self, mappers: &'a MapperRegistry) -> EndpointContext<'a> {
        EndpointContext {
            tx: self.tx.as_ref(),
            realm: &self.realm,
            issuer: Issuer {
                url: &self.issuer,
                keys: &self.keys,
                now: self.now,
            },
            registry: mappers,
        }
    }

    /// The session the token belongs to.
    pub(crate) fn session(&self) -> Option<&UserSession> {
        self.token.session.as_ref().map(|(session, _)| session)
    }

    /// Fails unless the token's session authenticated the user recently and strongly enough,
    /// for a sensitive request of an operation that needs a step-up only for those.
    pub(crate) fn step_up(&self) -> Result<(), AccountError> {
        stepped_up(&self.realm, &self.token, self.now)
    }

    /// An event of `kind` for the request's user, client, session and address.
    pub(crate) fn event(&self, kind: EventKind) -> LoginEvent {
        let event = LoginEvent::new(EventId::generate(), self.realm.context(), kind, self.now)
            .for_user(self.user.id)
            .for_client(self.client.client_id.clone());
        let event = self
            .token
            .session
            .as_ref()
            .map(|(session, _)| session.id)
            .into_iter()
            .fold(event, LoginEvent::in_session);
        self.ip_address.into_iter().fold(event, LoginEvent::from_ip)
    }

    /// Records `events` as the realm stores them, commits, then hands them to the realm's
    /// listeners.
    pub(crate) async fn commit(
        self,
        events: impl IntoIterator<Item = LoginEvent> + Send,
    ) -> Result<(), AccountError> {
        let Self {
            tx,
            realm,
            events: publisher,
            ..
        } = self;
        let dispatches: Vec<Dispatch> = stream::iter(events)
            .then(|event| publisher.record_login(tx.as_ref(), &realm, event))
            .try_collect()
            .await?;
        tx.commit().await?;
        future::join_all(dispatches.into_iter().map(Dispatch::send)).await;
        Ok(())
    }
}

/// Fails unless a login of this server authenticated the user in the token's session recently
/// enough and, when the realm asks for a level, reached it within that time. Sessions grants
/// started (JWT bearer, CIBA, impersonation, token exchange) never count.
fn stepped_up(realm: &Realm, token: &ActiveToken, now: Timestamp) -> Result<(), AccountError> {
    let settings = &realm.account;
    let max_age = settings.reauthentication;
    let session = token
        .session
        .as_ref()
        .map(|(session, _)| session)
        .filter(|session| session.origin == SessionOrigin::Login);
    let recent = session.is_some_and(|session| {
        TimeDelta::from_std(max_age).is_ok_and(|max_age| now - session.authenticated_at <= max_age)
    });
    let leveled = settings.level.as_ref().is_none_or(|acr| {
        realm
            .acr_levels
            .level_of(acr)
            .is_some_and(|level| holds(session, level, max_age, now))
    });
    if recent && leveled {
        Ok(())
    } else {
        Err(AccountError::insufficient_authentication(
            max_age,
            settings.level.as_ref(),
        ))
    }
}

/// Whether `session` reached `level` at most `max_age` ago.
fn holds(
    session: Option<&UserSession>,
    level: AuthenticationLevel,
    max_age: Duration,
    now: Timestamp,
) -> bool {
    session.is_some_and(|session| session.assurance.levels.holds(level, max_age, now))
}

/// The credentials of the `Authorization: Bearer` header.
fn bearer_token(headers: &HeaderMap) -> Result<&str, AccountError> {
    headers
        .get(AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split_once(separator::SCHEME))
        .filter(|(name, _)| name.eq_ignore_ascii_case(scheme::BEARER))
        .map(|(_, token)| token.trim())
        .filter(|token| !token.is_empty())
        .ok_or_else(AccountError::missing_token)
}

/// The enabled tenant the request names.
async fn tenant(
    state: &AccountState,
    parts: &Parts,
    path: &BTreeMap<String, String>,
) -> Result<Tenant, AccountError> {
    let host = parts
        .headers
        .get(HOST)
        .and_then(|value| value.to_str().ok());
    let address = state
        .realms()
        .tenant_address(host, path)
        .ok_or_else(AccountError::not_found)?;
    if let Some(tenant) = parts
        .extensions
        .get::<ResolvedTenant>()
        .and_then(|resolved| resolved.for_address(&address))
    {
        return Ok(tenant.clone());
    }
    let sys = state.store().begin_system().await?;
    let tenant = match &address {
        TenantAddress::Name(name) => sys.tenants().get_by_name(name).await?,
        TenantAddress::Domain(domain) => sys.tenants().get_by_domain(domain).await?,
    };
    sys.rollback().await?;
    tenant
        .filter(|tenant| tenant.enabled)
        .ok_or_else(AccountError::not_found)
}

/// The `account` roles among the user's effective roles that the token's client may carry (all
/// of them with full scope, otherwise those within its role scope).
async fn account_roles(
    tx: &dyn TenantTransaction,
    realm: &Realm,
    account: &Client,
    token: &ActiveToken,
) -> Result<BTreeSet<AccountRole>, AccountError> {
    let ctx = realm.context();
    let effective = effective_roles(tx, ctx, token.user.id).await?;
    let granted = if token.client.full_scope_allowed {
        effective
    } else {
        let scopes = GrantedScopes::grant(
            &token.client,
            tx.client_scopes().list(ctx).await?,
            &ScopeRequest::parse(Some(&token.claims.scope)),
        )?;
        granted_roles(tx, ctx, &token.client, &scopes, effective).await?
    };
    Ok(tx
        .roles()
        .get_many(ctx, &granted)
        .await?
        .into_iter()
        .filter(|role| role.container == RoleContainer::Client(account.id))
        .filter_map(|role| AccountRole::parse(role.name.as_str()))
        .collect())
}

fn account_client_id() -> ClientIdentifier {
    ClientIdentifier::from_builtin(account::CLIENT_ID)
}
