use kc_model::{AdminRoleMapping, Component, ComponentId, LdapFederation};
use kc_storage::{OriginFilter, Page, UserQuery};

use crate::error::AdminError;
use crate::escalation::administers;
use crate::representation::LdapMapperRepresentation;
use crate::request::AdminRequest;
use crate::violation::Refusal;

/// The LDAP provider `id` of the realm.
pub(super) async fn find<P>(
    request: &AdminRequest<P>,
    id: ComponentId,
) -> Result<Component, AdminError> {
    request
        .tx
        .components()
        .get(request.context(), id)
        .await?
        .filter(|component| component.config.ldap_federation().is_some())
        .ok_or_else(AdminError::not_found)
}

/// The LDAP provider `id` of the realm, for a change of it, of its mappers or of what its users
/// get from them: guarded by [`may_change`].
pub(super) async fn find_to_change<P>(
    request: &AdminRequest<P>,
    id: ComponentId,
) -> Result<Component, AdminError> {
    let provider = find(request, id).await?;
    may_change(request, &[ldap(&provider)])?;
    Ok(provider)
}

/// The LDAP provider `id` of the realm, for deleting or unlinking the users imported from it:
/// a realm admin's, whoever they are, admins outranking the actor among them.
pub(super) async fn find_with_users<P>(
    request: &AdminRequest<P>,
    id: ComponentId,
) -> Result<Component, AdminError> {
    let provider = find_to_change(request, id).await?;
    request.only_realm_admins()?;
    Ok(provider)
}

/// Whether the realm holds a user imported from `provider`.
pub(super) async fn has_users<P>(
    request: &AdminRequest<P>,
    provider: &Component,
) -> Result<bool, AdminError> {
    let query = UserQuery {
        origin: Some(OriginFilter::FederatedBy(provider.id)),
        ..UserQuery::default()
    };
    let found = request
        .tx
        .users()
        .search(request.context(), &query, Page::first(ONE_USER))
        .await?;
    Ok(!found.is_empty())
}

/// The page that tells whether a provider has imported users.
const ONE_USER: u32 = 1;

/// The mapper `id` below `provider`.
pub(super) async fn find_mapper<P>(
    request: &AdminRequest<P>,
    provider: &Component,
    id: ComponentId,
) -> Result<Component, AdminError> {
    request
        .tx
        .components()
        .get(request.context(), id)
        .await?
        .filter(|component| {
            component.parent_id == Some(provider.id)
                && LdapMapperRepresentation::of(component).is_some()
        })
        .ok_or_else(AdminError::not_found)
}

pub(super) fn ldap(provider: &Component) -> Option<&LdapFederation> {
    provider.config.ldap_federation()
}

fn allows_admin_roles(federation: Option<&LdapFederation>) -> bool {
    federation.is_some_and(|federation| federation.admin_roles == AdminRoleMapping::Allowed)
}

/// Fails with 403 unless the actor administers the realm when any of `providers` may grant
/// admin roles: changing such a provider or its mappers, or syncing it, changes who gets them.
pub(super) fn may_change<P>(
    request: &AdminRequest<P>,
    providers: &[Option<&LdapFederation>],
) -> Result<(), AdminError> {
    if providers
        .iter()
        .any(|provider| allows_admin_roles(*provider))
        && !administers(&request.actor, request.context())
    {
        Err(AdminError::forbidden(&Refusal::AdminRoleNotHeld))
    } else {
        Ok(())
    }
}

/// Fails with 403 unless the actor administers the realm when `changed` finds or binds the
/// users imported through `existing` elsewhere: their passwords are what its directory accepts.
pub(super) fn may_repoint<P>(
    request: &AdminRequest<P>,
    existing: Option<&LdapFederation>,
    changed: &LdapFederation,
) -> Result<(), AdminError> {
    if existing.is_some_and(|existing| !existing.same_source(changed)) {
        request.only_realm_admins()
    } else {
        Ok(())
    }
}
