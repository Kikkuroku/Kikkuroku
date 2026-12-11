mod providers;
mod routing;

use std::collections::BTreeSet;

use async_trait::async_trait;
use kc_model::vocabulary::authenticator::config;
use kc_model::{Organization, StringMap, User};

use super::password::username_hint;
use crate::config::{ConfigEntries, ConfigError, StepConfig, check_config};
use crate::error::AuthResult;
use crate::form::Form;
use crate::outcome::{Message, Outcome, Page};
use crate::provider::{Authenticator, StepContext};
use crate::vocabulary::{CONFIG_LIST_SEPARATOR, field, note};

use self::routing::route;

/// Identity-first login in realms with organizations: asks who is signing in, then sends an
/// address whose verified domain redirects to an organization's identity provider there.
/// Anyone else goes on to the next step with their name filled in. The answer depends on the
/// name typed and the organizations' data only, never on whether an account exists. `Routing`
/// widens or narrows who is sent.
#[derive(Debug, Clone, Copy, Default)]
pub struct OrganizationIdentityFirst;

/// How the step picks the provider to send someone to.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Routing {
    /// Without another destination, the organization's only provider for logging in.
    single_provider: bool,
    /// Names never sent to a provider, as typed, lowercase.
    excluded: BTreeSet<String>,
    /// Only verified domains tell the organization of an address.
    verified_domains_only: bool,
}

impl StepConfig for Routing {
    fn parse(config: Option<&StringMap>) -> Result<Self, ConfigError> {
        let entries = ConfigEntries::of(config);
        Ok(Self {
            single_provider: entries.flag(config::ROUTE_SINGLE_PROVIDER, false)?,
            excluded: entries
                .optional(config::EXCLUDED_USERS)
                .into_iter()
                .flat_map(|names| names.split(CONFIG_LIST_SEPARATOR))
                .map(str::trim)
                .filter(|name| !name.is_empty())
                .map(str::to_lowercase)
                .collect(),
            verified_domains_only: entries.flag(config::VERIFIED_DOMAINS_ONLY, false)?,
        })
    }
}

impl Routing {
    /// Whether the name given is never routed.
    fn excludes(&self, given: &str) -> bool {
        self.excluded.contains(&given.to_lowercase())
    }
}

#[async_trait]
impl Authenticator for OrganizationIdentityFirst {
    fn requires_user(&self) -> bool {
        false
    }

    fn check_config(&self, config: Option<&StringMap>) -> Result<(), ConfigError> {
        check_config::<Routing>(config)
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

/// On to the next step with `username` filled in, noting the organization the login is for.
pub(super) fn passed(username: &str, organization: Option<&Organization>) -> Outcome {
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

#[cfg(test)]
mod tests {
    use kc_model::{
        DomainName, IdentityProviderId, IdentityProviderLink, OrganizationDomain, OrganizationId,
        RealmId, TenantContext, TenantId,
    };

    use super::providers::destination;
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
        assert_eq!(
            destination(&acme, Some(&domain("acme.example")), None),
            Some(sso)
        );
        assert_eq!(
            destination(&acme, Some(&domain("other.example")), None),
            None
        );
        assert_eq!(destination(&acme, None, None), None);
        let unverified = organization(sso, redirecting(sso, false));
        assert_eq!(
            destination(&unverified, Some(&domain("acme.example")), None),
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
            destination(&quiet, Some(&domain("acme.example")), None),
            None
        );
    }

    #[test]
    fn the_single_provider_comes_after_a_redirecting_domain() {
        let (sso, partner) = (
            IdentityProviderId::generate(),
            IdentityProviderId::generate(),
        );
        let acme = organization(sso, redirecting(sso, true));
        let address = domain("acme.example");
        assert_eq!(destination(&acme, Some(&address), Some(partner)), Some(sso));
        assert_eq!(destination(&acme, None, Some(partner)), Some(partner));
    }

    fn routing(entries: &[(&str, &str)]) -> Result<Routing, ConfigError> {
        let config: StringMap = entries
            .iter()
            .map(|&(key, value)| (key.to_owned(), value.to_owned()))
            .collect();
        Routing::parse(Some(&config))
    }

    #[test]
    fn excluded_names_are_what_was_typed_in_any_case() {
        let excluded = ["Admin", "ops@acme.example"].join(CONFIG_LIST_SEPARATOR);
        let excluding = routing(&[(config::EXCLUDED_USERS, &excluded)]).unwrap();
        assert!(excluding.excludes("admin"));
        assert!(excluding.excludes("OPS@acme.example"));
        assert!(!excluding.excludes("operations"));
        assert_eq!(
            routing(&[(config::ROUTE_SINGLE_PROVIDER, "sometimes")]),
            Err(ConfigError::invalid(config::ROUTE_SINGLE_PROVIDER))
        );
        assert_eq!(routing(&[]), Ok(Routing::default()));
    }
}
