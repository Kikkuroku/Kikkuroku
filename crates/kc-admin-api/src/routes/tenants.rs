use axum::Json;
use axum::http::StatusCode;
use kc_core::{
    Administration, FirstAdmin, RealmBlueprint, TenantProvisioning, default_keys, hash_password,
    password_violations, provision,
};
use kc_model::validation::{Refusals, Refused};
use kc_model::vocabulary::required_action::UPDATE_PASSWORD;
use kc_model::{
    AdminResource, Alias, Credential, CredentialData, CredentialId, FieldPath, Invalid, Realm,
    RealmId, Tenant, TenantId, TenantName, User, UserId,
};
use schemars::JsonSchema;
use serde::Deserialize;

use super::tenant_route;
use super::transfers::ExportParams;
use crate::api::{Api, DOCUMENTS, Doc, get, post};
use crate::error::AdminError;
use crate::extract::{Body, Document, Ids, Params};
use crate::negotiation::{Accepted, Formatted};
use crate::paging::{PageParams, Paged};
use crate::representation::{
    NewTenant, ServerInfoRepresentation, TenantAdmin, TenantRepresentation,
};
use crate::request::{Change, ManageTenants, OperatorRequest, ViewTenants};
use crate::transfer::{
    ImportStrategy, TenantDocument, TenantImport, TenantImportReport, export_tenant, import_tenant,
    tenant_within_one_import,
};
use crate::version::{Precondition, Versioned};
use crate::violation::Refusal;
use crate::vocabulary::{capture, field, segment, tag};

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
struct TenantPath {
    managed_tenant: String,
}

pub(super) fn routes() -> Api {
    Api::new(tag::TENANTS)
        .route(
            &tenant_route(&[segment::SERVER_INFO]),
            get(
                server_info,
                Doc::new("What the installation runs and supports")
                    .ok::<ServerInfoRepresentation>(),
            ),
        )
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
            &tenant_route(&[segment::TENANT_IMPORTS]),
            post(
                import_document,
                Doc::new(
                    "Create a tenant with its realms from a tenant document; the tenant is \
                     deleted again when a realm cannot be imported",
                )
                .query::<TenantImportOptions>()
                .body_in::<TenantDocument>(DOCUMENTS)
                .created::<TenantImportReport>(),
            ),
        )
        .route(
            &tenant_route(&[segment::TENANTS, capture::MANAGED_TENANT, segment::DOCUMENT]),
            get(
                export_document,
                Doc::new("The tenant with every realm as a tenant document")
                    .query::<ExportParams>()
                    .ok_in::<TenantDocument>(DOCUMENTS),
            ),
        )
        .route(
            &tenant_route(&[segment::TENANTS, capture::MANAGED_TENANT]),
            get(
                read,
                Doc::new("Read a tenant")
                    .ok::<TenantRepresentation>()
                    .versioned(),
            )
            .put(
                update,
                Doc::new("Rename for display, suspend or resume a tenant")
                    .body::<TenantRepresentation>()
                    .ok::<TenantRepresentation>()
                    .versioned(),
            )
            .delete(
                remove,
                Doc::new("Delete a tenant with everything it holds").no_content(),
            ),
        )
}

async fn server_info(
    request: OperatorRequest<ViewTenants>,
) -> Result<Json<ServerInfoRepresentation>, AdminError> {
    let info =
        ServerInfoRepresentation::of(request.state.authenticators(), request.state.providers());
    request.close().await?;
    Ok(Json(info))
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

#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
struct TenantImportOptions {
    /// What happens to the blueprint's entities the realm documents name.
    #[serde(default)]
    strategy: ImportStrategy,
}

/// A new tenant with the realms of `document`, for moving tenants between installations.
async fn import_document(
    request: OperatorRequest<ManageTenants>,
    Params(options): Params<TenantImportOptions>,
    Document(document): Document<TenantDocument>,
) -> Result<(StatusCode, Json<TenantImportReport>), AdminError> {
    tenant_within_one_import(&document)?;
    let import = TenantImport {
        strategy: options.strategy,
        hashing: request.state.hashing(),
        verifiers: request.state.verifiers(),
        presets: request.state.presets(),
        validators: request.state.validators(),
        default_limits: request.state.default_limits(),
        components: request.state.components(),
        scanner: request.state.scanner(),
        now: request.now,
    };
    let (tenant, report) = Box::pin(import_tenant(
        request.state.store(),
        request.state.tenancy(),
        &document,
        import,
    ))
    .await?;
    let change = Change::create(AdminResource::Tenant, &tenant_path(&tenant.name))
        .with_representation(&report.tenant);
    request.commit([change]).await?;
    Ok((StatusCode::CREATED, Json(report)))
}

/// The tenant with its realms, users and secrets as the parameters ask.
async fn export_document(
    request: OperatorRequest<ManageTenants>,
    Ids(path): Ids<TenantPath>,
    Params(params): Params<ExportParams>,
    Accepted(format): Accepted,
) -> Result<Formatted<TenantDocument>, AdminError> {
    let tenant = find(&request, &path).await?;
    let document = export_tenant(
        request.state.store(),
        request.state.tenancy(),
        &tenant,
        params.options(),
    )
    .await?;
    request.close().await?;
    Ok(Formatted(format, document))
}

async fn read(
    request: OperatorRequest<ViewTenants>,
    Ids(path): Ids<TenantPath>,
) -> Result<Versioned<TenantRepresentation>, AdminError> {
    let tenant = find(&request, &path).await?;
    request.close().await?;
    Versioned::new(TenantRepresentation::from(&tenant))
}

/// Changes the display name or suspends and resumes the tenant; the system tenant cannot be
/// suspended.
async fn update(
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
async fn remove(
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
            Refused::new(field::DOMAINS, Invalid::Reserved).with_parameters(reserved),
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
