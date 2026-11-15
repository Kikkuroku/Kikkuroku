mod checking;
mod reading;

use std::borrow::Cow;
use std::collections::BTreeSet;

use kc_model::realm::{
    AttributeDefinition, AttributeGroup, Localization, LoginSettings, UserProfileConfig,
};
use kc_model::{Realm, RealmContext, ScopeName, User};

use super::access::Access;
use super::context::ProfileContext;
use super::rules::ValidatorRegistry;

pub use self::checking::validate_profile;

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
}
