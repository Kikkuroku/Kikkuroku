//! Memberships that signing in through an organization's identity provider brings.

use futures::{StreamExt, TryStreamExt, stream};
use kc_model::{IdentityProvider, OrganizationId, User};

use crate::error::LoginResult;
use crate::service::Browser;

/// Makes `user` a member of the enabled organizations linking `provider` with automatic
/// membership; returns the organizations joined now.
pub(crate) async fn join_through(
    browser: Browser<'_>,
    provider: &IdentityProvider,
    user: &User,
) -> LoginResult<Vec<OrganizationId>> {
    if !browser.realm.organizations_enabled {
        return Ok(Vec::new());
    }
    let context = browser.realm.context();
    let organizations = browser.tx.organizations();
    let linking = organizations.linked_to(context, provider.id).await?;
    let joining = linking
        .iter()
        .filter(|organization| organization.enabled)
        .filter_map(|organization| {
            organization
                .identity_providers
                .get(&provider.id)
                .filter(|link| link.auto_membership)
                .map(|link| (organization.id, link.membership_type))
        });
    let added: Vec<(OrganizationId, bool)> = stream::iter(joining)
        .then(|(organization, membership)| async move {
            organizations
                .add_member(context, organization, user.id, membership)
                .await
                .map(|added| (organization, added))
        })
        .try_collect()
        .await?;
    Ok(added
        .into_iter()
        .filter(|(_, added)| *added)
        .map(|(organization, _)| organization)
        .collect())
}
