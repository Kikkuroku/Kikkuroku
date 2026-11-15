use kc_model::{DomainName, Email, Organization, User};

use super::super::lookup::find_user;
use crate::config::StepConfig;
use crate::error::AuthResult;
use crate::outcome::{Outcome, Redirect};
use crate::provider::StepContext;
use crate::vocabulary::note;

use super::providers::{destination, home_providers, named_provider, single_provider};
use super::{Candidates, Routing, passed};

/// Sends `username` to their organization's identity provider, or on to the next step.
pub(super) async fn route(ctx: &StepContext<'_>, username: &str) -> AuthResult<Outcome> {
    let routing = Routing::parse(ctx.config)?;
    let user = find_user(ctx, username).await?;
    if routing.excludes(username, user.as_ref()) {
        return Ok(passed(username, None));
    }
    let domain = Email::parse(username)
        .ok()
        .or_else(|| {
            user.as_ref()
                .and_then(|user| user.email.as_ref())
                .map(|email| email.address.clone())
        })
        .and_then(|email| email.domain());
    let found = organization_of(ctx, user.as_ref(), domain.as_ref(), &routing).await?;
    let Some(organization) = found else {
        return Ok(passed(username, None));
    };
    let candidates = Candidates {
        named: named_provider(ctx, user.as_ref(), routing.provider_attribute.as_ref()).await?,
        home: home_providers(ctx, user.as_ref(), routing.local_users).await?,
        single: if routing.single_provider {
            single_provider(ctx, &organization).await?
        } else {
            None
        },
    };
    let Some(provider) = destination(&organization, domain.as_ref(), &candidates) else {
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

/// The enabled organization the login is for: the one the authorization request names, else
/// the one owning `domain` (verified, if `routing` says so), else the user's only one.
async fn organization_of(
    ctx: &StepContext<'_>,
    user: Option<&User>,
    domain: Option<&DomainName>,
    routing: &Routing,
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
        (None, Some(domain)) => organizations
            .get_by_domain(realm, domain)
            .await?
            .filter(|owner| {
                !routing.verified_domains_only
                    || owner
                        .domains
                        .get(domain)
                        .is_some_and(|owned| owned.verified)
            }),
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
