use kc_core::{admin_groups_among, admin_roles_among};
use kc_model::RealmContext;
use kc_storage::TenantTransaction;

use super::MappedUser;
use crate::error::BrokerResult;

/// `mapped` without roles of `realm-management` (also through composites), and without groups
/// conferring one.
pub(crate) async fn without_admin_roles(
    tx: &dyn TenantTransaction,
    realm: RealmContext,
    mapped: MappedUser,
) -> BrokerResult<MappedUser> {
    let admin_roles = admin_roles_among(tx, realm, &mapped.granted).await?;
    let admin_groups = admin_groups_among(tx, realm, &mapped.joined).await?;
    Ok(MappedUser {
        granted: mapped.granted.difference(&admin_roles).copied().collect(),
        joined: mapped.joined.difference(&admin_groups).copied().collect(),
        ..mapped
    })
}
