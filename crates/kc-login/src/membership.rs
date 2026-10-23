//! Memberships that signing in through an organization's identity provider brings.

use futures::{StreamExt, TryStreamExt, stream};
use kc_model::{IdentityProvider, User};

use crate::error::LoginResult;
use crate::service::Browser;

/// Makes `user`, who signed in through `provider`, a member of the enabled organizations that
/// link the provider with automatic membership, in the way each link says. Existing memberships
/// stay as they are.
pub(crate) async fn join_through(
    browser: Browser<'_>,
    provider: &IdentityProvider,
    user: &User,
) -> LoginResult<()> {
    if !browser.realm.organizations_enabled {
        return Ok(());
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
    stream::iter(joining)
        .then(|(organization, membership)| {
            organizations.add_member(context, organization, user.id, membership)
        })
        .try_collect::<Vec<bool>>()
        .await?;
    Ok(())
}
