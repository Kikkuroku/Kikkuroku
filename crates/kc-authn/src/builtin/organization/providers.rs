use std::collections::BTreeSet;

use futures::future::try_join_all;
use futures::{StreamExt, TryStreamExt, stream};
use kc_model::{
    Alias, AttributeName, DomainName, IdentityProvider, IdentityProviderId, Organization, User,
};

use crate::error::AuthResult;
use crate::provider::StepContext;

use super::Candidates;

/// The identity providers the user signs in with: only for users without a first factor of
/// their own, unless `local_users`.
pub(super) async fn home_providers(
    ctx: &StepContext<'_>,
    user: Option<&User>,
    local_users: bool,
) -> AuthResult<BTreeSet<IdentityProviderId>> {
    let Some(user) = user else {
        return Ok(BTreeSet::new());
    };
    let realm = ctx.realm.context();
    let own_factor = !local_users
        && ctx
            .tx
            .credentials()
            .list_for_user(realm, user.id)
            .await?
            .iter()
            .any(|credential| credential.data.kind().first_factor());
    if own_factor {
        return Ok(BTreeSet::new());
    }
    let identities = ctx
        .tx
        .federated_identities()
        .list_for_user(realm, user.id)
        .await?;
    stream::iter(identities)
        .then(|identity| async move {
            ctx.tx
                .identity_providers()
                .get_by_alias(realm, &identity.identity_provider)
                .await
        })
        .try_filter_map(|provider| async move { Ok(provider.map(|provider| provider.id)) })
        .try_collect()
        .await
        .map_err(Into::into)
}

/// The provider the user's attribute `attribute` names by alias.
pub(super) async fn named_provider(
    ctx: &StepContext<'_>,
    user: Option<&User>,
    attribute: Option<&AttributeName>,
) -> AuthResult<Option<IdentityProviderId>> {
    let alias = user
        .zip(attribute)
        .and_then(|(user, attribute)| user.attributes.get(attribute.as_str()))
        .and_then(|values| values.first())
        .and_then(|alias| Alias::parse(alias).ok());
    Ok(match alias {
        Some(alias) => ctx
            .tx
            .identity_providers()
            .get_by_alias(ctx.realm.context(), &alias)
            .await?
            .map(|provider| provider.id),
        None => None,
    })
}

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

/// The identity provider of `organization` to send someone to: the one the user's attribute
/// names, else their only home provider, else the provider a verified domain of the
/// organization redirects `domain` to, else the organization's single provider. Providers the
/// organization does not link do not count.
pub(crate) fn destination(
    organization: &Organization,
    domain: Option<&DomainName>,
    candidates: &Candidates,
) -> Option<IdentityProviderId> {
    let linked =
        |provider: &IdentityProviderId| organization.identity_providers.contains_key(provider);
    let home: Vec<IdentityProviderId> = candidates.home.iter().copied().filter(linked).collect();
    candidates
        .named
        .filter(linked)
        .or(match home.as_slice() {
            [only] => Some(*only),
            _ => None,
        })
        .or_else(|| {
            domain
                .and_then(|domain| organization.domains.get(domain))
                .filter(|domain| domain.verified && domain.auto_redirect)
                .and_then(|domain| domain.identity_provider)
        })
        .or(candidates.single)
}
