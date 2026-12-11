use kc_model::{DomainName, Email, Organization};

use crate::config::StepConfig;
use crate::error::AuthResult;
use crate::outcome::{Outcome, Redirect};
use crate::provider::StepContext;
use crate::vocabulary::note;

use super::providers::{destination, single_provider};
use super::{Routing, passed};

/// Sends whoever typed `username` to the identity provider of the organization the name
/// belongs to, or on to the next step. Only what was typed and the organizations' own data
/// decide: no account is looked up, so a known account gets the answer an unknown name gets.
pub(super) async fn route(ctx: &StepContext<'_>, username: &str) -> AuthResult<Outcome> {
    let routing = Routing::parse(ctx.config)?;
    if routing.excludes(username) {
        return Ok(passed(username, None));
    }
    let domain = Email::parse(username).ok().and_then(|email| email.domain());
    let found = organization_of(ctx, domain.as_ref(), &routing).await?;
    let Some(organization) = found else {
        return Ok(passed(username, None));
    };
    let single = if routing.single_provider {
        single_provider(ctx, &organization).await?
    } else {
        None
    };
    let Some(provider) = destination(&organization, domain.as_ref(), single) else {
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
/// the one owning `domain` (verified, if `routing` says so).
async fn organization_of(
    ctx: &StepContext<'_>,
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
    Ok(found.filter(|organization| organization.enabled))
}
