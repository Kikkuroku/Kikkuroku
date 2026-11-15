use std::borrow::Cow;
use std::collections::BTreeSet;
use std::sync::LazyLock;

use kc_model::AttributeName;
use kc_model::realm::{AttributeDefinition, Localization, UserProfileConfig, Validation};
use kc_model::vocabulary::attribute;

use super::super::changes::AttributeChanges;
use super::super::context::ProfileTarget;
use super::super::values::{ROOT_ATTRIBUTES, current_values};
use super::super::vocabulary::LOCALE_DISPLAY_NAME;

use super::{ProfileAttribute, UserProfile};

static DEFAULT_PROFILE: LazyLock<UserProfileConfig> = LazyLock::new(UserProfileConfig::default);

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

impl<'a> UserProfile<'a> {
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

    pub(super) fn definitions(&self) -> impl Iterator<Item = Cow<'a, AttributeDefinition>> {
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
