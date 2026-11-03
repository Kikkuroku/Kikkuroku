use std::borrow::Cow;
use std::collections::BTreeSet;
use std::sync::LazyLock;

use kc_model::realm::{
    AttributeDefinition, AttributeGroup, Localization, LoginSettings, UserProfileConfig, Validation,
};
use kc_model::vocabulary::attribute;
use kc_model::{AttributeName, Realm, RealmContext, ScopeName, User};
use kc_storage::TenantTransaction;

use super::access::{Access, Situation};
use super::changes::AttributeChanges;
use super::context::{ProfileContext, ProfileTarget};
use super::error::FieldError;
use super::resolve::Run;
use super::rules::{Check, ValidatorRegistry};
use super::values::{ROOT_ATTRIBUTES, current_values, normalize};
use super::vocabulary::LOCALE_DISPLAY_NAME;

static DEFAULT_PROFILE: LazyLock<UserProfileConfig> = LazyLock::new(UserProfileConfig::default);
static NO_SCOPES: BTreeSet<ScopeName> = BTreeSet::new();
static BUILT_IN_VALIDATORS: ValidatorRegistry = ValidatorRegistry::new();
static NOTHING_LOCKED: BTreeSet<String> = BTreeSet::new();

/// A realm's user profile as one context sees it.
#[derive(Debug, Clone, Copy)]
pub struct UserProfile<'a> {
    /// The realm whose profile this is; awaited validators are asked only with one.
    realm: Option<RealmContext>,
    config: &'a UserProfileConfig,
    login: &'a LoginSettings,
    localization: Option<&'a Localization>,
    scopes: &'a BTreeSet<ScopeName>,
    validators: &'a ValidatorRegistry,
    context: ProfileContext,
    locked: &'a BTreeSet<String>,
}

/// An attribute of the profile and what the context may do with it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileAttribute<'a> {
    pub definition: Cow<'a, AttributeDefinition>,
    pub access: Access,
}

impl ProfileAttribute<'_> {
    pub fn name(&self) -> &str {
        self.definition.name.as_str()
    }
}

/// A validated profile: the user with the submitted changes applied.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileUpdate {
    user: User,
    changed: BTreeSet<String>,
}

impl ProfileUpdate {
    pub fn user(&self) -> &User {
        &self.user
    }

    pub fn into_user(self) -> User {
        self.user
    }

    /// Attributes whose values differ from the current user's; for a new user, every attribute
    /// with a value.
    pub fn changed(&self) -> &BTreeSet<String> {
        &self.changed
    }

    pub fn is_changed(&self, attribute: &str) -> bool {
        self.changed.contains(attribute)
    }
}

impl<'a> UserProfile<'a> {
    /// Without localization, requested scopes or custom validators.
    pub fn new(
        config: &'a UserProfileConfig,
        login: &'a LoginSettings,
        context: ProfileContext,
    ) -> Self {
        Self {
            realm: None,
            config,
            login,
            localization: None,
            scopes: &NO_SCOPES,
            validators: &BUILT_IN_VALIDATORS,
            context,
            locked: &NOTHING_LOCKED,
        }
    }

    pub fn for_realm(realm: &'a Realm, context: ProfileContext) -> Self {
        Self {
            realm: Some(realm.context()),
            localization: realm.localization.as_ref(),
            ..Self::new(&realm.user_profile, &realm.login, context)
        }
    }

    /// Offers a `locale` attribute (for registration, account and admin) unless the
    /// configuration defines one.
    #[must_use]
    pub fn with_localization(self, localization: &'a Localization) -> Self {
        Self {
            localization: Some(localization),
            ..self
        }
    }

    /// The scopes of the current login or token; they select scope-dependent attributes and
    /// requirements outside the admin context.
    #[must_use]
    pub fn with_requested_scopes(self, scopes: &'a BTreeSet<ScopeName>) -> Self {
        Self { scopes, ..self }
    }

    #[must_use]
    pub fn with_validators(self, validators: &'a ValidatorRegistry) -> Self {
        Self { validators, ..self }
    }

    /// With `locked` read-only whatever the configuration says, e.g. the attributes a user
    /// federation provider owns.
    #[must_use]
    pub fn with_locked(self, locked: &'a BTreeSet<String>) -> Self {
        Self { locked, ..self }
    }

    /// The attribute group `name` of the configuration.
    pub fn group(&self, name: &str) -> Option<&'a AttributeGroup> {
        self.config.groups.iter().find(|group| group.name == name)
    }

    pub const fn context(&self) -> ProfileContext {
        self.context
    }

    /// The attributes of the profile in display order. Username and e-mail are always part of
    /// it; attributes whose scopes were not requested are left out.
    pub fn attributes(&self, target: ProfileTarget<'_>) -> Vec<ProfileAttribute<'a>> {
        let situation = self.situation(target);
        self.definitions()
            .filter_map(|definition| {
                situation
                    .access(&definition)
                    .map(|access| ProfileAttribute { definition, access })
            })
            .collect()
    }

    /// The attributes of `target` outside the profile that this context may see under the
    /// realm's `UnmanagedAttributes` policy, by name: multi-valued, without validations. A new
    /// user has none.
    pub fn unmanaged(&self, target: ProfileTarget<'_>) -> Vec<ProfileAttribute<'a>> {
        let ProfileTarget::Existing(user) = target else {
            return Vec::new();
        };
        let profiled: BTreeSet<String> = self
            .definitions()
            .map(|definition| definition.name.to_string())
            .collect();
        let situation = self.situation(target);
        user.attributes
            .keys()
            .filter(|name| !profiled.contains(*name) && !ROOT_ATTRIBUTES.contains(&name.as_str()))
            .filter_map(|name| {
                let parsed = AttributeName::parse(name).ok()?;
                situation
                    .unmanaged(self.config.unmanaged_attributes, name)
                    .map(|access| ProfileAttribute {
                        definition: Cow::Owned(AttributeDefinition {
                            display_name: None,
                            multivalued: true,
                            ..AttributeDefinition::named(parsed, name)
                        }),
                        access,
                    })
            })
            .collect()
    }

    /// The current values of the attributes of the profile; a new user has none.
    pub fn current_values(&self, target: ProfileTarget<'_>) -> AttributeChanges {
        match target {
            ProfileTarget::Existing(user) => self
                .attributes(target)
                .into_iter()
                .map(|found| (found.name().to_owned(), current_values(user, found.name())))
                .collect(),
            ProfileTarget::New(_) => AttributeChanges::new(),
        }
    }

    /// Validates `changes` and applies them to `target`. Every attribute the context may edit
    /// is checked, changed or not: required attributes need a value, single-valued ones at most
    /// one, and every value has to pass the attribute's validations (and a length limit when
    /// it has none). Attributes the context may not edit must be left out or submitted
    /// unchanged. Uniqueness of usernames and e-mail addresses is left to the caller.
    pub fn validate(
        &self,
        target: ProfileTarget<'_>,
        changes: &AttributeChanges,
    ) -> Result<ProfileUpdate, Vec<FieldError>> {
        let attributes = self.attributes(target);
        Run {
            config: self.config,
            validators: self.validators,
            situation: self.situation(target),
            changes,
            attributes: &attributes,
        }
        .outcome()
        .map(|(user, changed)| ProfileUpdate { user, changed })
    }

    /// This profile's validators with the verdicts of the awaited ones on every value the rules
    /// could check when validating `changes` to `target`: the submitted, current and default
    /// values of each attribute one of them validates. The realm's own validators are found
    /// with `tx`.
    pub async fn checked(
        &self,
        tx: &dyn TenantTransaction,
        target: ProfileTarget<'_>,
        changes: &AttributeChanges,
    ) -> ValidatorRegistry {
        let Some(realm) = self.realm.filter(|_| self.validators.awaits_any()) else {
            return self.validators.clone();
        };
        let checks: BTreeSet<Check> = self
            .definitions()
            .flat_map(|definition| {
                let name = definition.name.as_str();
                let values: BTreeSet<String> = changes
                    .get(name)
                    .map(|submitted| normalize(name, submitted))
                    .unwrap_or_default()
                    .into_iter()
                    .chain(
                        target
                            .existing()
                            .map(|user| current_values(user, name))
                            .unwrap_or_default(),
                    )
                    .chain(definition.default_value.iter().cloned())
                    .collect();
                definition
                    .validations
                    .iter()
                    .filter_map(|validation| match validation {
                        Validation::Custom { validator, config }
                            if self.validators.awaits(validator) =>
                        {
                            Some((validator, config))
                        }
                        _ => None,
                    })
                    .flat_map(|(provider, config)| {
                        values.iter().map(|value| Check {
                            provider: provider.clone(),
                            config: config.clone(),
                            value: value.clone(),
                        })
                    })
                    .collect::<Vec<_>>()
            })
            .collect();
        Box::pin(self.validators.with_verdicts(tx, realm, checks)).await
    }

    /// [`Self::validate`] with the verdicts of the awaited validators fetched first
    /// ([`Self::checked`]).
    pub async fn validate_checked(
        &self,
        tx: &dyn TenantTransaction,
        target: ProfileTarget<'_>,
        changes: &AttributeChanges,
    ) -> Result<ProfileUpdate, Vec<FieldError>> {
        let validators = Box::pin(self.checked(tx, target, changes)).await;
        let profile: UserProfile<'_> = *self;
        profile
            .with_validators(&validators)
            .validate(target, changes)
    }

    fn situation<'s>(&'s self, target: ProfileTarget<'s>) -> Situation<'s> {
        Situation {
            context: self.context,
            login: self.login,
            scopes: self.scopes,
            target,
            locked: self.locked,
        }
    }

    fn definitions(&self) -> impl Iterator<Item = Cow<'a, AttributeDefinition>> {
        let config = self.config;
        let identity = [attribute::USERNAME, attribute::EMAIL]
            .into_iter()
            .filter(move |name| config.attribute(name).is_none())
            .filter_map(|name| DEFAULT_PROFILE.attribute(name))
            .map(Cow::Borrowed);
        let locale = self
            .localization
            .filter(|_| {
                config.attribute(attribute::LOCALE).is_none() && self.context.offers_locale()
            })
            .map(|localization| Cow::Owned(locale_attribute(localization)));
        identity
            .chain(config.attributes.iter().map(Cow::Borrowed))
            .chain(locale)
    }
}

/// Validates `changes` to the profile of `target`; see [`UserProfile::validate`].
pub fn validate_profile(
    profile: &UserProfile<'_>,
    target: ProfileTarget<'_>,
    changes: &AttributeChanges,
) -> Result<ProfileUpdate, Vec<FieldError>> {
    profile.validate(target, changes)
}

fn locale_attribute(localization: &Localization) -> AttributeDefinition {
    AttributeDefinition::new(attribute::LOCALE, LOCALE_DISPLAY_NAME).validated_by([
        Validation::Options(
            localization
                .supported_locales
                .iter()
                .map(ToString::to_string)
                .collect(),
        ),
    ])
}
