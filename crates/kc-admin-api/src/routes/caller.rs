use axum::Json;
use futures::{TryStreamExt, stream};
use kc_model::{Client, OrganizationAdmin, OrganizationId, Realm, User};
use kc_storage::TenantTransaction;

use super::realm_route;
use crate::api::{Api, Doc, get};
use crate::auth::{AdminActor, Reach};
use crate::error::AdminError;
use crate::representation::{
    AdministeredOrganizationRepresentation, CallerRepresentation, CallerStepUpRepresentation,
    CallerUserRepresentation, IssuerRepresentation, ReachRepresentation, seconds,
};
use crate::request::{AdminRequest, Caller};
use crate::vocabulary::{segment, tag};

pub(super) fn routes() -> Api {
    Api::new(tag::REALMS).route(
        &realm_route(&[segment::ME]),
        get(
            me,
            Doc::new("Who calls, and what they hold in the realm").ok::<CallerRepresentation>(),
        ),
    )
}

/// What the issuing realm holds of the caller.
struct Issued {
    user: User,
    client: Client,
    realm: Realm,
    organizations: Vec<AdministeredOrganizationRepresentation>,
}

async fn me(request: AdminRequest<Caller>) -> Result<Json<CallerRepresentation>, AdminError> {
    let actor = &request.actor;
    let issued = if actor.realm.tenant() == request.tenant.context() {
        issued(request.tx.as_ref(), actor).await?
    } else {
        let tx = request.state.store().begin(actor.realm.tenant()).await?;
        let read = issued(tx.as_ref(), actor).await;
        tx.rollback().await?;
        read?
    };
    let tenancy = request.state.tenancy();
    let issuing = IssuerRepresentation {
        tenant: match actor.reach {
            Reach::AllTenants => tenancy.system_tenant().clone(),
            Reach::Realm | Reach::Tenant => request.tenant.name.clone(),
        },
        realm: issued.realm.name.clone(),
    };
    let service_account = issued.user.is_service_account();
    let caller = CallerRepresentation {
        user: CallerUserRepresentation {
            id: issued.user.id,
            service_account,
            first_name: issued.user.first_name,
            last_name: issued.user.last_name,
            username: issued.user.username,
        },
        client_id: issued.client.client_id,
        issuer: issuing,
        reach: match actor.reach {
            Reach::Realm => ReachRepresentation::Realm,
            Reach::Tenant => ReachRepresentation::Tenant,
            Reach::AllTenants => ReachRepresentation::Installation,
        },
        roles: actor
            .roles
            .iter()
            .map(|role| role.name().to_owned())
            .collect(),
        organizations: issued.organizations,
        step_up: issued
            .realm
            .admin
            .step_up
            .as_ref()
            .filter(|_| !service_account)
            .map(|policy| CallerStepUpRepresentation {
                reauthentication_seconds: seconds(policy.reauthentication),
                level: policy.level.clone(),
                satisfied: actor.pending_step_up.is_none(),
            }),
        authenticated_at: actor.authenticated_at,
    };
    request.close().await?;
    Ok(Json(caller))
}

async fn issued(tx: &dyn TenantTransaction, actor: &AdminActor) -> Result<Issued, AdminError> {
    let missing = AdminError::invalid_token;
    let user = tx.users().get(actor.realm, actor.user_id).await?;
    let client = tx.clients().get(actor.realm, actor.client_id).await?;
    let realm = tx.realms().get(actor.realm).await?;
    let organizations = stream::iter(actor.organizations.iter().map(Ok))
        .and_then(|(id, access)| administered(tx, actor, *id, *access))
        .try_filter_map(|found| std::future::ready(Ok(found)))
        .try_collect()
        .await?;
    Ok(Issued {
        user: user.ok_or_else(missing)?,
        client: client.ok_or_else(missing)?,
        realm: realm.ok_or_else(missing)?,
        organizations,
    })
}

async fn administered(
    tx: &dyn TenantTransaction,
    actor: &AdminActor,
    id: OrganizationId,
    access: OrganizationAdmin,
) -> Result<Option<AdministeredOrganizationRepresentation>, AdminError> {
    Ok(tx
        .organizations()
        .get(actor.realm, id)
        .await?
        .map(|organization| AdministeredOrganizationRepresentation {
            id,
            name: organization.name,
            access: access.into(),
        }))
}
