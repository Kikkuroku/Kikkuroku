mod providers;
mod routing;

use std::collections::BTreeSet;

use async_trait::async_trait;
use kc_model::vocabulary::authenticator::config;
use kc_model::{AttributeName, Email, IdentityProviderId, Organization, StringMap, User};

use super::password::username_hint;
use crate::config::{ConfigEntries, ConfigError, StepConfig, check_config};
use crate::error::AuthResult;
use crate::form::Form;
use crate::outcome::{Message, Outcome, Page};
use crate::provider::{Authenticator, StepContext};
use crate::vocabulary::{CONFIG_LIST_SEPARATOR, field, note};

use self::routing::route;

/// Identity-first login in realms with organizations: asks who is signing in, then sends a
/// member of an organization to the organization's identity provider when they sign in only
/// there, or when the domain of their address is verified and redirects to one. Anyone else goes
/// on to the next step with their name filled in. [`Routing`] widens or narrows who is sent.
#[derive(Debug, Clone, Copy, Default)]
pub struct OrganizationIdentityFirst;

/// How the step picks the provider to send someone to.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Routing {
    /// Users with a password or passkey also go to their home provider.
    local_users: bool,
    /// Without another destination, the organization's only provider for logging in.
    single_provider: bool,
    /// The user attribute holding the alias of the user's home provider.
    provider_attribute: Option<AttributeName>,
    /// Usernames and e-mail addresses never sent to a provider, lowercase.
    excluded: BTreeSet<String>,
    /// Only verified domains tell the organization of an address.
    verified_domains_only: bool,
}

impl StepConfig for Routing {
    fn parse(config: Option<&StringMap>) -> Result<Self, ConfigError> {
        let entries = ConfigEntries::of(config);
        Ok(Self {
            local_users: entries.flag(config::ROUTE_LOCAL_USERS, false)?,
            single_provider: entries.flag(config::ROUTE_SINGLE_PROVIDER, false)?,
            provider_attribute: entries
                .parsed(config::HOME_PROVIDER_ATTRIBUTE, AttributeName::parse)?,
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
    /// Whether the name given, or the username or e-mail address of the user it names, is
    /// never routed.
    fn excludes(&self, given: &str, user: Option<&User>) -> bool {
        let username = user.map(|user| user.username.as_str());
        let address = user.and_then(User::email_address).map(Email::as_str);
        [Some(given), username, address]
            .into_iter()
            .flatten()
            .any(|name| self.excluded.contains(&name.to_lowercase()))
    }
}

/// The providers routing chooses from besides the organization's redirecting domains.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Candidates {
    /// The provider the user's attribute names.
    named: Option<IdentityProviderId>,
    /// The providers the user signs in with.
    home: BTreeSet<IdentityProviderId>,
    /// The organization's only provider for logging in, when routing falls back to it.
    single: Option<IdentityProviderId>,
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
        DomainName, IdentityProviderLink, OrganizationDomain, OrganizationId, RealmId,
        TenantContext, TenantId,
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

    fn home(providers: impl IntoIterator<Item = IdentityProviderId>) -> Candidates {
        Candidates {
            home: providers.into_iter().collect(),
            ..Candidates::default()
        }
    }

    #[test]
    fn verified_redirecting_domains_lead_to_their_provider() {
        let sso = IdentityProviderId::generate();
        let acme = organization(sso, redirecting(sso, true));
        let none = Candidates::default();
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
        assert_eq!(destination(&acme, None, &home([sso])), Some(sso));
        assert_eq!(destination(&acme, None, &home([other])), None);
        assert_eq!(
            destination(&acme, None, &home([sso, other])),
            Some(sso),
            "providers the organization does not link do not count"
        );
    }

    #[test]
    fn the_named_provider_comes_first_and_the_single_one_last() {
        let (sso, partner, stranger) = (
            IdentityProviderId::generate(),
            IdentityProviderId::generate(),
            IdentityProviderId::generate(),
        );
        let acme = organization(sso, redirecting(sso, true))
            .with_identity_provider(partner, IdentityProviderLink::default());
        let address = domain("acme.example");
        let named = |provider| Candidates {
            named: Some(provider),
            ..home([sso])
        };
        assert_eq!(
            destination(&acme, Some(&address), &named(partner)),
            Some(partner)
        );
        assert_eq!(
            destination(&acme, Some(&address), &named(stranger)),
            Some(sso),
            "a provider the organization does not link"
        );
        let single = Candidates {
            single: Some(partner),
            ..Candidates::default()
        };
        assert_eq!(destination(&acme, Some(&address), &single), Some(sso));
        assert_eq!(destination(&acme, None, &single), Some(partner));
    }

    fn routing(entries: &[(&str, &str)]) -> Result<Routing, ConfigError> {
        let config: StringMap = entries
            .iter()
            .map(|&(key, value)| (key.to_owned(), value.to_owned()))
            .collect();
        Routing::parse(Some(&config))
    }

    #[test]
    fn excluded_users_are_named_by_username_or_address_in_any_case() {
        let excluded = ["Admin", "ops@acme.example"].join(CONFIG_LIST_SEPARATOR);
        let excluding = routing(&[(config::EXCLUDED_USERS, &excluded)]).unwrap();
        let realm = TenantContext::new(TenantId::generate()).realm(RealmId::generate());
        let ops = User::new(
            kc_model::UserId::generate(),
            realm,
            "operations".parse().unwrap(),
            chrono::Utc::now(),
        )
        .with_email("OPS@acme.example".parse().unwrap(), true);
        assert!(excluding.excludes("admin", None));
        assert!(excluding.excludes("operations", Some(&ops)));
        assert!(!excluding.excludes("jane", None));
        assert_eq!(
            routing(&[(config::ROUTE_LOCAL_USERS, "sometimes")]),
            Err(ConfigError::invalid(config::ROUTE_LOCAL_USERS))
        );
        assert_eq!(routing(&[]), Ok(Routing::default()));
    }
}
