use futures::future::try_join_all;
use kc_model::{DomainName, IdentityProvider, IdentityProviderId, Organization};

use crate::error::AuthResult;
use crate::provider::StepContext;

/// The one provider of `organization` that allows logging in, if it has exactly one.
pub(super) async fn single_provider(
    ctx: &StepContext<'_>,
    organization: &Organization,
) -> AuthResult<Option<IdentityProviderId>> {
    let realm = ctx.realm.context();
    let providers = try_join_all(
        organization
            .identity_providers
            .keys()
            .map(|id| ctx.tx.identity_providers().get(realm, *id)),
    )
    .await?;
    let usable: Vec<IdentityProviderId> = providers
        .into_iter()
        .flatten()
        .filter(IdentityProvider::allows_login)
        .map(|provider| provider.id)
        .collect();
    Ok(match usable.as_slice() {
        [only] => Some(*only),
        _ => None,
    })
}

/// The identity provider of `organization` to send someone to: the provider a verified domain
/// of the organization redirects `domain` to, else `single`, the organization's single
/// provider when routing falls back to it.
pub(crate) fn destination(
    organization: &Organization,
    domain: Option<&DomainName>,
    single: Option<IdentityProviderId>,
) -> Option<IdentityProviderId> {
    domain
        .and_then(|domain| organization.domains.get(domain))
        .filter(|domain| domain.verified && domain.auto_redirect)
        .and_then(|domain| domain.identity_provider)
        .or(single)
}
