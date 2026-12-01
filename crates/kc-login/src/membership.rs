//! Memberships that signing in through an organization's identity provider brings.

use futures::{StreamExt, TryStreamExt, stream};
use kc_model::{IdentityProvider, MembershipType, OrganizationId, User};

use crate::error::LoginResult;
use crate::service::Browser;

/// How the account signing in through a provider came to be.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Account {
    /// The first broker login through the provider created it.
    Created,
    /// It existed before it was linked to the provider.
    Existing,
}

impl Account {
    /// The membership a link asking for `wanted` gives the account: only accounts the
    /// provider's login created become managed, since a managed member is deleted with its
    /// membership.
    const fn membership(self, wanted: MembershipType) -> MembershipType {
        match self {
            Self::Created => wanted,
            Self::Existing => MembershipType::Unmanaged,
        }
    }
}

/// Makes `user` a member of the enabled organizations linking `provider` with automatic
/// membership; returns the organizations joined now.
pub(crate) async fn join_through(
    browser: Browser<'_>,
    provider: &IdentityProvider,
    user: &User,
    account: Account,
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
                .map(|link| (organization.id, account.membership(link.membership_type)))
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_accounts_the_provider_created_become_managed() {
        let managed = MembershipType::Managed;
        assert_eq!(Account::Created.membership(managed), managed);
        assert_eq!(
            Account::Existing.membership(managed),
            MembershipType::Unmanaged
        );
        assert_eq!(
            Account::Created.membership(MembershipType::Unmanaged),
            MembershipType::Unmanaged
        );
    }
}
