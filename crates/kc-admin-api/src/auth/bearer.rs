use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use axum::http::HeaderMap;
use axum::http::header::AUTHORIZATION;
use kc_core::effective_roles;
use kc_crypto::UnverifiedJws;
use kc_model::vocabulary::{audience, management};
use kc_model::{
    ActorHome, ClientIdentifier, OrganizationAdmin, OrganizationId, Realm, RealmContext, RealmName,
    RoleContainer, Tenant, TenantAddress, Timestamp, UserId,
};
use kc_oidc::endpoint::{ActiveToken, EndpointContext, active_access_token};
use kc_oidc::vocabulary::{scheme, separator};
use kc_oidc::{GrantedScopes, Issuer, MapperRegistry, ScopeRequest, granted_roles};
use kc_storage::TenantTransaction;
use schemars::JsonSchema;
use serde::Deserialize;

use super::{ActorSession, AdminActor, AdminRole, Reach, step_up};
use crate::admin_scope::admin_api_scope;
use crate::error::AdminError;
use crate::state::{AdminState, Tenancy};

/// The realm a request addresses, by name, within its tenant when that exists and is enabled.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Addressed<'a> {
    pub(crate) tenant: Option<&'a Tenant>,
    pub(crate) realm: &'a RealmName,
}

/// The credentials of the `Authorization: Bearer` header.
pub(crate) fn bearer_token(headers: &HeaderMap) -> Result<&str, AdminError> {
    headers
        .get(AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split_once(separator::SCHEME))
        .filter(|(name, _)| name.eq_ignore_ascii_case(scheme::BEARER))
        .map(|(_, token)| token.trim())
        .filter(|token| !token.is_empty())
        .ok_or_else(AdminError::missing_token)
}

/// Verifies `token` with the keys of the realm that issued it and loads the caller's admin
/// roles. Accepted issuers are the addressed realm, its tenant's admin realm and the system
/// tenant's admin realm, and the token must be for the admin API: its `aud`, and its client
/// bound to the issuing realm's `admin-api` scope now (by id, whatever the scope's name);
/// anything else is an invalid token.
pub(crate) async fn authenticate(
    state: &AdminState,
    addressed: Addressed<'_>,
    token: &str,
    now: Timestamp,
    ip_address: Option<IpAddr>,
) -> Result<AdminActor, AdminError> {
    let issuer = untrusted_issuer(token).ok_or_else(AdminError::invalid_token)?;
    let tenancy = state.tenancy();
    let system = TenantAddress::Name(tenancy.system_tenant().clone());
    let system = state.enabled_tenant(&system).await?;
    let candidate = candidates(tenancy, addressed, system.as_ref())
        .into_iter()
        .find(|candidate| tenancy.issuer(candidate.tenant, candidate.realm) == issuer)
        .ok_or_else(AdminError::invalid_token)?;
    let tx = state.store().begin(candidate.tenant.context()).await?;
    let actor = verify(state, tx.as_ref(), &candidate, token, &issuer, now).await;
    tx.rollback().await?;
    actor.map(|actor| AdminActor {
        ip_address,
        ..actor
    })
}

/// A realm whose tokens may address the requested realm.
struct Candidate<'a> {
    tenant: &'a Tenant,
    realm: &'a RealmName,
    reach: Reach,
}

/// The addressed realm, its tenant's admin realm and the system tenant's admin realm, as far as
/// their tenants exist and are enabled.
fn candidates<'a>(
    tenancy: &'a dyn Tenancy,
    addressed: Addressed<'a>,
    system: Option<&'a Tenant>,
) -> Vec<Candidate<'a>> {
    let admin_realm = tenancy.admin_realm();
    let own = addressed
        .tenant
        .into_iter()
        .flat_map(|tenant| [(tenant, addressed.realm), (tenant, admin_realm)]);
    own.chain(system.map(|system| (system, admin_realm)))
        .map(|(tenant, realm)| Candidate {
            tenant,
            realm,
            reach: match (
                realm == admin_realm,
                tenant.name == *tenancy.system_tenant(),
            ) {
                (false, _) => Reach::Realm,
                (true, false) => Reach::Tenant,
                (true, true) => Reach::AllTenants,
            },
        })
        .collect()
}

#[derive(Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
struct UntrustedClaims {
    iss: String,
}

/// The `iss` claim before verification, only to pick the realm whose keys verify the token.
fn untrusted_issuer(token: &str) -> Option<String> {
    let jws = UnverifiedJws::parse(token).ok()?;
    serde_json::from_slice::<UntrustedClaims>(jws.untrusted_payload())
        .ok()
        .map(|claims| claims.iss)
}

async fn verify(
    state: &AdminState,
    tx: &dyn TenantTransaction,
    candidate: &Candidate<'_>,
    token: &str,
    issuer: &str,
    now: Timestamp,
) -> Result<AdminActor, AdminError> {
    let realm = tx
        .realms()
        .get_by_name(candidate.realm)
        .await?
        .filter(|realm| realm.enabled)
        .ok_or_else(AdminError::invalid_token)?;
    let keys = state.keys().key_ring(tx, realm.context()).await?;
    let registry = MapperRegistry::default();
    let ctx = EndpointContext {
        tx,
        realm: &realm,
        issuer: Issuer {
            url: issuer,
            keys: &keys,
            now,
        },
        registry: &registry,
    };
    let active = active_access_token(&ctx, token).await?;
    let scopes = GrantedScopes::grant(
        &active.client,
        tx.client_scopes().list(realm.context()).await?,
        &ScopeRequest::parse(Some(&active.claims.scope)),
    )?;
    let admin_api = admin_api_scope(realm.id);
    let for_admin_api = active.claims.aud.contains(audience::ADMIN_API)
        && scopes.scopes().iter().any(|scope| scope.id == admin_api);
    if !for_admin_api {
        return Err(AdminError::invalid_token());
    }
    let roles = admin_roles(tx, &realm, &active, &scopes).await?;
    let organizations = match candidate.reach {
        Reach::Realm if active.client.full_scope_allowed => {
            administered(tx, realm.context(), active.user.id).await?
        }
        Reach::Realm | Reach::Tenant | Reach::AllTenants => BTreeMap::new(),
    };
    Ok(AdminActor {
        realm: realm.context(),
        reach: candidate.reach,
        user_id: active.user.id,
        client_id: active.client.id,
        roles,
        organizations,
        ip_address: None,
        pending_step_up: step_up::pending(&realm, &active, now),
        authenticated_at: active
            .session
            .as_ref()
            .map(|(session, _)| session.authenticated_at),
        session: active.session.as_ref().map(|(session, _)| ActorSession {
            id: session.id,
            expires_at: session.expires_at,
            username: active.user.username.clone(),
            home: ActorHome {
                context: realm.context(),
                tenant: candidate.tenant.name.clone(),
                realm: candidate.realm.clone(),
                issuer: issuer.to_owned(),
            },
            impersonated: session.impersonated_by.is_some(),
        }),
    })
}

/// The organizations the user administers as a member. They cannot be narrowed by a client's
/// role scope, so only tokens of clients with full scope carry them.
async fn administered(
    tx: &dyn TenantTransaction,
    realm: RealmContext,
    user: UserId,
) -> Result<BTreeMap<OrganizationId, OrganizationAdmin>, AdminError> {
    Ok(tx
        .organizations()
        .memberships_of(realm, user)
        .await?
        .into_iter()
        .filter_map(|member| member.admin.map(|admin| (member.organization_id, admin)))
        .collect())
}

/// The `realm-management` roles among the user's effective roles that the token's client may
/// carry (all of them with full scope, otherwise those within its role scope).
async fn admin_roles(
    tx: &dyn TenantTransaction,
    realm: &Realm,
    token: &ActiveToken,
    scopes: &GrantedScopes,
) -> Result<BTreeSet<AdminRole>, AdminError> {
    let ctx = realm.context();
    let Some(management) = tx
        .clients()
        .get_by_client_id(ctx, &management_client_id())
        .await?
    else {
        return Ok(BTreeSet::new());
    };
    let effective = effective_roles(tx, ctx, token.user.id).await?;
    let granted = if token.client.full_scope_allowed {
        effective
    } else {
        granted_roles(tx, ctx, &token.client, scopes, effective).await?
    };
    Ok(tx
        .roles()
        .get_many(ctx, &granted)
        .await?
        .into_iter()
        .filter(|role| role.container == RoleContainer::Client(management.id))
        .filter_map(|role| AdminRole::parse(role.name.as_str()))
        .collect())
}

pub(crate) fn management_client_id() -> ClientIdentifier {
    ClientIdentifier::from_builtin(management::CLIENT_ID)
}
