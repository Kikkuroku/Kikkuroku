mod attributes;
mod building;
mod errors;

use std::collections::BTreeSet;

use kc_model::User;
use kc_model::realm::UserProfileConfig;

use super::access::Situation;
use super::changes::AttributeChanges;
use super::error::FieldError;
use super::profile::ProfileAttribute;
use super::rules::ValidatorRegistry;
use super::values::{current_values, normalize};

/// The values an attribute ends up with.
struct Resolved {
    name: String,
    values: Vec<String>,
}

impl Resolved {
    fn new(name: &str, values: Vec<String>) -> Self {
        Self {
            name: name.to_owned(),
            values,
        }
    }
}

/// One validation of submitted changes.
pub(crate) struct Run<'r, 'a> {
    pub(crate) config: &'r UserProfileConfig,
    pub(crate) validators: &'r ValidatorRegistry,
    pub(crate) situation: Situation<'r>,
    pub(crate) changes: &'r AttributeChanges,
    /// The profile's attributes in this situation.
    pub(crate) attributes: &'r [ProfileAttribute<'a>],
}

impl Run<'_, '_> {
    /// The updated user and the names of the changed attributes, or every field error.
    pub(crate) fn outcome(&self) -> Result<(User, BTreeSet<String>), Vec<FieldError>> {
        let outcomes: Vec<Result<Option<Resolved>, Vec<FieldError>>> = self
            .attributes
            .iter()
            .map(|attribute| self.managed(attribute).map(Some))
            .chain(
                self.changes
                    .names()
                    .filter(|name| {
                        self.attributes
                            .iter()
                            .all(|attribute| attribute.name() != *name)
                    })
                    .map(|name| self.other(name)),
            )
            .collect();
        let errors: Vec<FieldError> = outcomes
            .iter()
            .filter_map(|outcome| outcome.as_ref().err())
            .flatten()
            .cloned()
            .collect();
        if errors.is_empty() {
            self.build(
                outcomes
                    .into_iter()
                    .filter_map(Result::ok)
                    .flatten()
                    .collect(),
            )
            .map_err(|error| vec![error])
        } else {
            Err(errors)
        }
    }

    fn current(&self, name: &str) -> Vec<String> {
        self.situation
            .target
            .existing()
            .map(|user| current_values(user, name))
            .unwrap_or_default()
    }

    fn submitted(&self, name: &str) -> Option<Vec<String>> {
        self.changes.get(name).map(|values| normalize(name, values))
    }
}
