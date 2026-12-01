use std::collections::BTreeSet;

use kc_model::{IdentityProviderId, MembershipType, Organization};

use crate::auth::{AdminAction, AdminArea, AdminTarget, Denied};
use crate::error::AdminError;
use crate::request::AdminRequest;

const MANAGE_USERS: AdminAction = AdminAction::Manage(AdminArea::Users);

/// The providers whose users `organization` makes its managed members when they sign in.
fn managing(organization: &Organization) -> BTreeSet<IdentityProviderId> {
    organization
        .identity_providers
        .iter()
        .filter(|(_, link)| link.auto_membership && link.membership_type == MembershipType::Managed)
        .map(|(provider, _)| *provider)
        .collect()
}

/// Whether `changed` makes managed members through a provider `existing` did not.
fn gains(existing: Option<&Organization>, changed: &Organization) -> bool {
    let before = existing.map(managing).unwrap_or_default();
    !managing(changed).is_subset(&before)
}

/// Fails with 403 unless the actor may manage users, when `changed` starts making the users
/// of a provider its managed members: their accounts then belong to the organization.
pub(super) async fn may_manage_through<P>(
    request: &AdminRequest<P>,
    existing: Option<&Organization>,
    changed: &Organization,
) -> Result<(), AdminError> {
    let realm = AdminTarget::Realm(request.context());
    if gains(existing, changed) && !request.may(&[MANAGE_USERS], realm).await? {
        return Err(Denied::new(MANAGE_USERS).into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use kc_model::{IdentityProviderLink, OrganizationId, RealmId, TenantContext, TenantId};

    use super::*;

    fn linked(links: &[(IdentityProviderId, bool, MembershipType)]) -> Organization {
        let realm = TenantContext::new(TenantId::generate()).realm(RealmId::generate());
        Organization {
            identity_providers: links
                .iter()
                .map(|(provider, auto_membership, membership_type)| {
                    (
                        *provider,
                        IdentityProviderLink {
                            auto_membership: *auto_membership,
                            membership_type: *membership_type,
                        },
                    )
                })
                .collect(),
            ..Organization::new(
                OrganizationId::generate(),
                realm,
                "Acme",
                "acme".parse().unwrap(),
            )
        }
    }

    #[test]
    fn only_new_automatic_managed_links_gain_managed_members() {
        let sso = IdentityProviderId::generate();
        let managed = linked(&[(sso, true, MembershipType::Managed)]);
        let manual = linked(&[(sso, false, MembershipType::Managed)]);
        let unmanaged = linked(&[(sso, true, MembershipType::Unmanaged)]);
        assert!(gains(None, &managed));
        assert!(gains(Some(&manual), &managed));
        assert!(gains(Some(&unmanaged), &managed));
        assert!(!gains(Some(&managed), &managed));
        assert!(!gains(None, &manual));
        assert!(!gains(None, &unmanaged));
        assert!(!gains(Some(&managed), &unmanaged));
    }
}
