use std::collections::BTreeSet;

use async_trait::async_trait;
use futures::{StreamExt, TryStreamExt, stream};
use kc_model::{DomainName, Email, IdentityProviderId, Organization, User};

use super::password::{find_user, username_hint};
use crate::error::AuthResult;
use crate::form::Form;
use crate::outcome::{Message, Outcome, Page, Redirect};
use crate::provider::{Authenticator, StepContext};
use crate::vocabulary::{field, note};

/// Identity-first login in realms with organizations: asks who is signing in, then sends a
/// member of an organization to the organization's identity provider when they sign in only
/// there, or when the domain of their address is verified and redirects to one. Anyone else goes
/// on to the next step with their name filled in.
#[derive(Debug, Clone, Copy, Default)]
pub struct OrganizationIdentityFirst;

#[async_trait]
impl Authenticator for OrganizationIdentityFirst {
    fn requires_user(&self) -> bool {
        false
    }

    async fn configured_for(&self, ctx: &StepContext<'_>, _: &User) -> AuthResult<bool> {
        Ok(ctx.realm.organizations_enabled)
    }

    /// Skipped when the realm has no organizations or the user is known already.
    async fn authenticate(&self, ctx: &StepContext<'_>) -> AuthResult<Outcome> {
        let organizations = ctx.realm.organizations_enabled
            && ctx.tx.organizations().count(ctx.realm.context()).await? > 0;
        if !organizations || ctx.user.is_some() {
            return Ok(Outcome::Attempted);
        }
        match username_hint(ctx) {
            Some(hint) => route(ctx, &hint).await,
            None => Ok(ask(None)),
        }
    }

    async fn action(&self, ctx: &StepContext<'_>, form: &Form) -> AuthResult<Outcome> {
        match form
            .get(field::USERNAME)
            .map(str::trim)
            .filter(|name| !name.is_empty())
        {
            Some(username) => route(ctx, username).await,
            None => Ok(ask(Some(Message::MissingUsername))),
        }
    }
}

fn ask(message: Option<Message>) -> Outcome {
    Outcome::page(Page::Username {
        username: None,
        message,
        passkey: None,
    })
}

/// Sends `username` to their organization's identity provider, or on to the next step.
async fn route(ctx: &StepContext<'_>, username: &str) -> AuthResult<Outcome> {
    let user = find_user(ctx, username).await?;
    let domain = Email::parse(username)
        .ok()
        .or_else(|| {
            user.as_ref()
                .and_then(|user| user.email.as_ref())
                .map(|email| email.address.clone())
        })
        .and_then(|email| email.domain());
    let Some(organization) = organization_of(ctx, user.as_ref(), domain.as_ref()).await? else {
        return Ok(passed(username, None));
    };
    let home = home_providers(ctx, user.as_ref()).await?;
    let Some(provider) = destination(&organization, domain.as_ref(), &home) else {
        return Ok(passed(username, Some(&organization)));
    };
    let alias = ctx
        .tx
        .identity_providers()
        .get(ctx.realm.context(), provider)
        .await?
        .filter(kc_model::IdentityProvider::allows_login)
        .map(|provider| provider.alias);
    Ok(alias.map_or_else(
        || passed(username, Some(&organization)),
        |alias| Outcome::Redirect(Redirect::IdentityProvider(alias)),
    ))
}

/// On to the next step with `username` filled in, noting the organization the login is for.
fn passed(username: &str, organization: Option<&Organization>) -> Outcome {
    let organization = organization.map(|organization| {
        (
            note::ORGANIZATION.to_owned(),
            organization.alias.to_string(),
        )
    });
    Outcome::Passed {
        notes: [(note::USERNAME_HINT.to_owned(), username.to_owned())]
            .into_iter()
            .chain(organization)
            .collect(),
    }
}

/// The enabled organization the login is for: the one the authorization request names, else
/// the one owning `domain`, else the user's only one.
async fn organization_of(
    ctx: &StepContext<'_>,
    user: Option<&User>,
    domain: Option<&DomainName>,
) -> AuthResult<Option<Organization>> {
    let realm = ctx.realm.context();
    let organizations = ctx.tx.organizations();
    let named = match ctx
        .session
        .notes
        .get(note::ORGANIZATION_HINT)
        .and_then(|alias| alias.parse().ok())
    {
        Some(alias) => organizations.get_by_alias(realm, &alias).await?,
        None => None,
    };
    let found = match (named, domain) {
        (Some(named), _) => Some(named),
        (None, Some(domain)) => organizations.get_by_domain(realm, domain).await?,
        (None, None) => None,
    };
    let found = match (found, user) {
        (Some(found), _) => Some(found),
        (None, Some(user)) => only_membership(ctx, user).await?,
        (None, None) => None,
    };
    Ok(found.filter(|organization| organization.enabled))
}

async fn only_membership(ctx: &StepContext<'_>, user: &User) -> AuthResult<Option<Organization>> {
    let realm = ctx.realm.context();
    match ctx
        .tx
        .organizations()
        .memberships_of(realm, user.id)
        .await?
        .as_slice()
    {
        [only] => Ok(ctx
            .tx
            .organizations()
            .get(realm, only.organization_id)
            .await?),
        _ => Ok(None),
    }
}

/// The identity providers the user signs in with when they have no first factor of their own.
async fn home_providers(
    ctx: &StepContext<'_>,
    user: Option<&User>,
) -> AuthResult<BTreeSet<IdentityProviderId>> {
    let Some(user) = user else {
        return Ok(BTreeSet::new());
    };
    let realm = ctx.realm.context();
    let own_factor = ctx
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

/// The identity provider of `organization` to send someone to: their only home provider the
/// organization links, else the provider a verified domain of the organization redirects
/// `domain` to.
pub(crate) fn destination(
    organization: &Organization,
    domain: Option<&DomainName>,
    home: &BTreeSet<IdentityProviderId>,
) -> Option<IdentityProviderId> {
    let linked: Vec<IdentityProviderId> = home
        .iter()
        .copied()
        .filter(|provider| organization.identity_providers.contains_key(provider))
        .collect();
    match linked.as_slice() {
        [only] => Some(*only),
        _ => domain
            .and_then(|domain| organization.domains.get(domain))
            .filter(|domain| domain.verified && domain.auto_redirect)
            .and_then(|domain| domain.identity_provider),
    }
}

#[cfg(test)]
mod tests {
    use kc_model::{
        IdentityProviderLink, OrganizationDomain, OrganizationId, RealmId, TenantContext, TenantId,
    };

    use super::*;

    fn domain(name: &str) -> DomainName {
        name.parse().unwrap()
    }

    fn organization(sso: IdentityProviderId, redirect: OrganizationDomain) -> Organization {
        let realm = TenantContext::new(TenantId::generate()).realm(RealmId::generate());
        Organization::new(
            OrganizationId::generate(),
            realm,
            "Acme",
            "acme".parse().unwrap(),
        )
        .with_identity_provider(sso, IdentityProviderLink::default())
        .with_domain(domain("acme.example"), redirect)
    }

    fn redirecting(provider: IdentityProviderId, verified: bool) -> OrganizationDomain {
        OrganizationDomain {
            verified,
            identity_provider: Some(provider),
            auto_redirect: true,
        }
    }

    #[test]
    fn verified_redirecting_domains_lead_to_their_provider() {
        let sso = IdentityProviderId::generate();
        let acme = organization(sso, redirecting(sso, true));
        let none = BTreeSet::new();
        assert_eq!(
            destination(&acme, Some(&domain("acme.example")), &none),
            Some(sso)
        );
        assert_eq!(
            destination(&acme, Some(&domain("other.example")), &none),
            None
        );
        assert_eq!(destination(&acme, None, &none), None);
        let unverified = organization(sso, redirecting(sso, false));
        assert_eq!(
            destination(&unverified, Some(&domain("acme.example")), &none),
            None
        );
        let quiet = organization(
            sso,
            OrganizationDomain {
                auto_redirect: false,
                ..redirecting(sso, true)
            },
        );
        assert_eq!(
            destination(&quiet, Some(&domain("acme.example")), &none),
            None
        );
    }

    #[test]
    fn users_without_a_first_factor_go_to_their_only_linked_provider() {
        let (sso, other) = (
            IdentityProviderId::generate(),
            IdentityProviderId::generate(),
        );
        let acme = organization(sso, OrganizationDomain::default());
        assert_eq!(destination(&acme, None, &BTreeSet::from([sso])), Some(sso));
        assert_eq!(destination(&acme, None, &BTreeSet::from([other])), None);
        assert_eq!(
            destination(&acme, None, &BTreeSet::from([sso, other])),
            Some(sso),
            "providers the organization does not link do not count"
        );
    }
}
