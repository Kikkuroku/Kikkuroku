use std::collections::BTreeSet;

use kc_model::vocabulary::separator;
use kc_model::{AttributeValues, SamlAttribute, SamlAttributeMapping, SamlValue, User, UserField};
use kc_oidc::TokenSubject;

/// An attribute of an assertion with its values.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MappedAttribute {
    pub attribute: SamlAttribute,
    pub values: Vec<String>,
}

/// The attributes `mappings` give `subject`, in their order: one with every value, or one per
/// value as each mapping says; mappings without values give none.
pub fn mapped_attributes<'a>(
    mappings: impl IntoIterator<Item = &'a SamlAttributeMapping>,
    subject: &TokenSubject,
) -> Vec<MappedAttribute> {
    mappings
        .into_iter()
        .flat_map(|mapping| {
            let values = values(&mapping.value, subject);
            let attribute = |values| MappedAttribute {
                attribute: mapping.attribute.clone(),
                values,
            };
            match (mapping.attribute.values, values.is_empty()) {
                (_, true) => Vec::new(),
                (AttributeValues::OneAttribute, false) => vec![attribute(values)],
                (AttributeValues::AttributePerValue, false) => values
                    .into_iter()
                    .map(|value| attribute(vec![value]))
                    .collect(),
            }
        })
        .collect()
}

/// What `value` reads of `subject`: role names once each, groups by path or name.
fn values(value: &SamlValue, subject: &TokenSubject) -> Vec<String> {
    match value {
        SamlValue::User { field } => user_values(&subject.user, field),
        SamlValue::Roles => {
            subject
                .roles
                .iter()
                .fold(
                    (Vec::new(), BTreeSet::new()),
                    |(mut names, mut seen), role| {
                        if seen.insert(&role.name) {
                            names.push(role.name.clone());
                        }
                        (names, seen)
                    },
                )
                .0
        }
        SamlValue::Groups { full_path } => subject
            .groups
            .iter()
            .map(|path| {
                if *full_path {
                    path.clone()
                } else {
                    path.rsplit(separator::GROUP_PATH)
                        .next()
                        .unwrap_or(path)
                        .to_owned()
                }
            })
            .collect(),
        SamlValue::Hardcoded { value } => vec![value.clone()],
        SamlValue::SessionNote { note } => subject
            .session
            .as_ref()
            .and_then(|session| session.notes.get(note))
            .cloned()
            .into_iter()
            .collect(),
        SamlValue::Organizations => subject
            .organizations
            .iter()
            .map(|organization| organization.organization.alias.to_string())
            .collect(),
    }
}

fn user_values(user: &User, field: &UserField) -> Vec<String> {
    match field {
        UserField::Id => vec![user.id.to_string()],
        UserField::Username => vec![user.username.to_string()],
        UserField::Email => user
            .email
            .iter()
            .map(|email| email.address.to_string())
            .collect(),
        UserField::EmailVerified => vec![
            user.email
                .as_ref()
                .is_some_and(|email| email.verified)
                .to_string(),
        ],
        UserField::FirstName => user.first_name.iter().cloned().collect(),
        UserField::LastName => user.last_name.iter().cloned().collect(),
        UserField::CreatedAt => vec![user.created_at.timestamp_millis().to_string()],
        UserField::Attribute(name) => user
            .attributes
            .get(name.as_str())
            .into_iter()
            .flatten()
            .cloned()
            .collect(),
    }
}
