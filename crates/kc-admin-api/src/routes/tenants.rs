use axum::Json;
use axum::http::StatusCode;
use kc_core::{
    Administration, FirstAdmin, RealmBlueprint, TenantProvisioning, default_keys, hash_password,
    password_violations, provision,
};
use kc_model::vocabulary::required_action::UPDATE_PASSWORD;
use kc_model::{
    AdminResource, Alias, Credential, CredentialData, CredentialId, Realm, RealmId, Tenant,
    TenantId, TenantName, User, UserId,
};
use schemars::JsonSchema;
use serde::Deserialize;

use super::tenant_route;
use crate::api::{Api, Doc, get};
use crate::error::{AdminError, FieldError, policy_error};
use crate::extract::{Body, Ids, Params};
use crate::paging::{PageParams, Paged};
use crate::representation::{NewTenant, TenantAdmin, TenantRepresentation};
use crate::request::{Change, ManageTenants, OperatorRequest, ViewTenants};
use crate::vocabulary::{capture, field, segment, separator, tag};

const SYSTEM_TENANT: &str = "the system tenant cannot be suspended or deleted";
const RESERVED: &str = "the server answers this domain itself";

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
struct TenantPath {
    managed_tenant: String,
}

pub(super) fn routes() -> Api {
    Api::new(tag::TENANTS)
        .route(
            &tenant_route(&[segment::TENANTS]),
            get(
                list,
                Doc::new("List the installation's tenants")
                    .query::<PageParams>()
                    .ok::<Paged<TenantRepresentation>>(),
            )
            .post(
                create,
                Doc::new(
                    "Create a tenant with its admin realm and, optionally, its first \
                     administrator",
                )
                .body::<NewTenant>()
                .created::<TenantRepresentation>(),
            ),
        )
        .route(
            &tenant_route(&[segment::TENANTS, capture::MANAGED_TENANT]),
            get(read, Doc::new("Read a tenant").ok::<TenantRepresentation>())
                .put(
                    update,
                    Doc::new("Rename for display, suspend or resume a tenant")
                        .body::<TenantRepresentation>()
                        .ok::<TenantRepresentation>(),
                )
                .delete(
                    remove,
                    Doc::new("Delete a tenant with everything it holds").no_content(),
                ),
        )
}

/// The installation's tenants, by name.
async fn list(
    request: OperatorRequest<ViewTenants>,
    Params(page): Params<PageParams>,
) -> Result<Json<Paged<TenantRepresentation>>, AdminError> {
    let paging = page.paging()?;
    let sys = request.state.store().begin_system().await?;
    let tenants = sys.tenants().list(paging.probe()).await?;
    sys.rollback().await?;
    request.close().await?;
    Ok(Json(paging.finish(tenants, |tenant| {
        TenantRepresentation::from(&tenant)
    })))
}

/// A new tenant whose admin realm administers it, with fresh keys and, when asked for, the
/// realm's first administrator.
async fn create(
    request: OperatorRequest<ManageTenants>,
    Body(body): Body<NewTenant>,
) -> Result<(StatusCode, Json<TenantRepresentation>), AdminError> {
    let tenant = body.tenant(TenantId::generate(), request.now)?;
    unreserved(&request, &tenant)?;
    let realm = Realm::new(
        RealmId::generate(),
        tenant.context(),
        request.state.tenancy().admin_realm().clone(),
    );
    let admin = match body.admin {
        Some(admin) => Some(first_admin(&request, &realm, admin).await?),
        None => None,
    };
    let provisioning = TenantProvisioning {
        keys: default_keys(realm.context(), request.now).await?,
        realm: RealmBlueprint::administering(realm, Administration::Tenant),
        admin,
        tenant,
    };
    let (tenant, _) = provision(request.state.store(), provisioning).await?;
    let representation = TenantRepresentation::from(&tenant);
    let change = Change::create(AdminResource::Tenant, &tenant_path(&tenant.name))
        .with_representation(&representation);
    request.commit([change]).await?;
    Ok((StatusCode::CREATED, Json(representation)))
}

/// The administrator `admin` describes, with its password hashed after the realm's policy
/// accepted it.
async fn first_admin<P>(
    request: &OperatorRequest<P>,
    realm: &Realm,
    admin: TenantAdmin,
) -> Result<FirstAdmin, AdminError> {
    let TenantAdmin {
        username,
        password,
        temporary,
    } = admin;
    let user = User {
        required_actions: temporary.then(update_password).into_iter().collect(),
        ..User::new(UserId::generate(), realm.context(), username, request.now)
    };
    let at = [field::ADMIN, field::PASSWORD].join(separator::FIELD);
    let violations: Vec<FieldError> =
        password_violations(&realm.credentials.password, password.expose(), &user)
            .into_iter()
            .map(|violation| policy_error(&at, violation))
            .collect();
    if !violations.is_empty() {
        return Err(AdminError::validation(violations));
    }
    let hash = hash_password(request.state.hashing(), password.expose().to_owned()).await?;
    Ok(FirstAdmin {
        password: Credential::new(
            CredentialId::generate(),
            realm.context(),
            user.id,
            CredentialData::Password(hash),
            request.now,
        ),
        user,
    })
}

fn update_password() -> Alias {
    Alias::parse(UPDATE_PASSWORD).expect("built-in required action aliases are valid")
}

async fn read(
    request: OperatorRequest<ViewTenants>,
    Ids(path): Ids<TenantPath>,
) -> Result<Json<TenantRepresentation>, AdminError> {
    let tenant = find(&request, &path).await?;
    request.close().await?;
    Ok(Json(TenantRepresentation::from(&tenant)))
}

/// Changes the display name or suspends and resumes the tenant; the system tenant cannot be
/// suspended.
async fn update(
    request: OperatorRequest<ManageTenants>,
    Ids(path): Ids<TenantPath>,
    Body(body): Body<TenantRepresentation>,
) -> Result<Json<TenantRepresentation>, AdminError> {
    let existing = find(&request, &path).await?;
    let changed = body.apply(existing)?;
    unreserved(&request, &changed)?;
    if !changed.enabled && changed.name == request.tenant.name {
        return Err(AdminError::conflict(SYSTEM_TENANT));
    }
    let sys = request.state.store().begin_system().await?;
    let stored = sys.tenants().update(changed).await?;
    sys.commit().await?;
    let representation = TenantRepresentation::from(&stored);
    let change = Change::update(AdminResource::Tenant, &tenant_path(&stored.name))
        .with_representation(&representation);
    request.commit([change]).await?;
    Ok(Json(representation))
}

/// Deletes the tenant with its realms and everything in them; the system tenant stays.
async fn remove(
    request: OperatorRequest<ManageTenants>,
    Ids(path): Ids<TenantPath>,
) -> Result<StatusCode, AdminError> {
    let tenant = find(&request, &path).await?;
    if tenant.name == request.tenant.name {
        return Err(AdminError::conflict(SYSTEM_TENANT));
    }
    let sys = request.state.store().begin_system().await?;
    sys.tenants().delete(tenant.id).await?;
    sys.commit().await?;
    request
        .commit([Change::delete(
            AdminResource::Tenant,
            &tenant_path(&tenant.name),
        )])
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Refuses domains the server answers itself, e.g. below its domain for tenants.
fn unreserved<P>(request: &OperatorRequest<P>, tenant: &Tenant) -> Result<(), AdminError> {
    let reserved: Vec<String> = tenant
        .domains
        .hosts()
        .filter(|domain| request.state.tenancy().reserves(domain))
        .map(ToString::to_string)
        .collect();
    if reserved.is_empty() {
        Ok(())
    } else {
        Err(AdminError::validation(vec![
            FieldError::new(field::DOMAINS, RESERVED).with_parameters(reserved),
        ]))
    }
}

async fn find<P>(request: &OperatorRequest<P>, path: &TenantPath) -> Result<Tenant, AdminError> {
    let name = TenantName::parse(&path.managed_tenant).map_err(|_| AdminError::not_found())?;
    let sys = request.state.store().begin_system().await?;
    let tenant = sys.tenants().get_by_name(&name).await?;
    sys.rollback().await?;
    tenant.ok_or_else(AdminError::not_found)
}

/// The resource path of a tenant, below the system tenant.
fn tenant_path(name: &TenantName) -> [&str; 2] {
    [segment::TENANTS, name.as_str()]
}
