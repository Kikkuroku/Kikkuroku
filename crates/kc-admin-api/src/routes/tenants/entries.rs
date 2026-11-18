use axum::Json;
use axum::http::StatusCode;
use kc_core::{
    Administration, FirstAdmin, RealmBlueprint, TenantProvisioning, default_keys, hash_password,
    password_violations, provision,
};
use kc_model::validation::{Refusals, Refused};
use kc_model::vocabulary::required_action::UPDATE_PASSWORD;
use kc_model::{
    AdminResource, Alias, Credential, CredentialData, CredentialId, FieldPath, Realm, RealmId,
    TenantId, TenantName, User, UserId,
};

use crate::error::AdminError;
use crate::extract::{Body, Ids, Params};
use crate::paging::{PageParams, Paged};
use crate::representation::{NewTenant, TenantAdmin, TenantRepresentation};
use crate::request::{Change, ManageTenants, OperatorRequest, ViewTenants};
use crate::version::{Precondition, Versioned};
use crate::violation::Refusal;
use crate::vocabulary::field;

use super::{TenantPath, find, tenant_path, unreserved};

/// The installation's tenants, by name.
pub(super) async fn list(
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
pub(super) async fn create(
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
        realm: RealmBlueprint::administering(realm, Administration::Tenant)
            .with_admin_ui(&request.state.tenancy().admin_ui()),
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
    let at = FieldPath::member(field::ADMIN).at(field::PASSWORD);
    let violations: Refusals =
        password_violations(&realm.credentials.password, password.expose(), &user)
            .into_iter()
            .map(|violation| Refused::new(at.clone(), violation))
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
    Alias::from_builtin(UPDATE_PASSWORD)
}

pub(super) async fn read(
    request: OperatorRequest<ViewTenants>,
    Ids(path): Ids<TenantPath>,
) -> Result<Versioned<TenantRepresentation>, AdminError> {
    let tenant = find(&request, &path).await?;
    request.close().await?;
    Versioned::new(TenantRepresentation::from(&tenant))
}

/// Changes the display name or suspends and resumes the tenant; the system tenant cannot be
/// suspended.
pub(super) async fn update(
    request: OperatorRequest<ManageTenants>,
    Ids(path): Ids<TenantPath>,
    precondition: Precondition,
    Body(body): Body<TenantRepresentation>,
) -> Result<Versioned<TenantRepresentation>, AdminError> {
    let name = TenantName::parse(&path.managed_tenant).map_err(|_| AdminError::not_found())?;
    let sys = request.state.store().begin_system().await?;
    let updated = async {
        let existing = sys
            .tenants()
            .get_by_name(&name)
            .await?
            .ok_or_else(AdminError::not_found)?;
        precondition.check(&TenantRepresentation::from(&existing))?;
        let changed = body.apply(existing)?;
        unreserved(&request, &changed)?;
        if !changed.enabled && changed.name == request.tenant.name {
            return Err(AdminError::conflict(&Refusal::SystemTenant));
        }
        Ok(sys.tenants().update(changed).await?)
    }
    .await;
    let stored = match updated {
        Ok(stored) => {
            sys.commit().await?;
            stored
        }
        Err(error) => {
            sys.rollback().await?;
            return Err(error);
        }
    };
    let representation = TenantRepresentation::from(&stored);
    let change = Change::update(AdminResource::Tenant, &tenant_path(&stored.name))
        .with_representation(&representation);
    request.commit([change]).await?;
    Versioned::new(representation)
}

/// Deletes the tenant with its realms and everything in them; the system tenant stays.
pub(super) async fn remove(
    request: OperatorRequest<ManageTenants>,
    Ids(path): Ids<TenantPath>,
) -> Result<StatusCode, AdminError> {
    let tenant = find(&request, &path).await?;
    if tenant.name == request.tenant.name {
        return Err(AdminError::conflict(&Refusal::SystemTenant));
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
