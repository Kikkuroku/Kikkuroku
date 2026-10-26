use std::fmt;

use serde::{Deserialize, Serialize};

use crate::error::ValidationError;
use crate::names::Alias;
use crate::protocol_mapper::ClaimPath;

/// Syntax of username templates (Keycloak's): `${ALIAS}`, `${CLAIM.path}`, and transformations
/// after the source: `${CLAIM.email | localpart | lowercase}`.
mod syntax {
    pub(super) const OPEN: &str = "${";
    pub(super) const CLOSE: char = '}';
    pub(super) const TRANSFORM_SEPARATOR: char = '|';
    pub(super) const ALIAS: &str = "ALIAS";
    pub(super) const CLAIM_PREFIX: &str = "CLAIM.";
    pub(super) const LOWERCASE: &str = "lowercase";
    pub(super) const UPPERCASE: &str = "uppercase";
    pub(super) const LOCALPART: &str = "localpart";
    pub(super) const SPACED_SEPARATOR: &str = " | ";
    pub(super) const EMAIL_DOMAIN: char = '@';
    pub(super) const FIELD: &str = "username template";
}

/// A username made of text and of values of the brokered identity, e.g.
/// `${ALIAS}.${CLAIM.email | localpart | lowercase}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct UsernameTemplate(Vec<TemplatePart>);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TemplatePart {
    Text(String),
    /// The identity provider's alias.
    Alias(Vec<Transformation>),
    /// The first value of a claim of the identity; nothing when it has none.
    Claim(ClaimPath, Vec<Transformation>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Transformation {
    Lowercase,
    Uppercase,
    /// The part of an e-mail address before the `@`.
    Localpart,
}

impl UsernameTemplate {
    pub fn parse(raw: &str) -> Result<Self, ValidationError> {
        let parts = parts(raw)?;
        if parts.is_empty() {
            Err(ValidationError::malformed(syntax::FIELD, "empty"))
        } else {
            Ok(Self(parts))
        }
    }

    pub fn parts(&self) -> &[TemplatePart] {
        &self.0
    }

    /// The username for an identity of the provider `alias`, whose claims `claim` reads.
    pub fn render(&self, alias: &Alias, claim: impl Fn(&ClaimPath) -> Option<String>) -> String {
        self.0
            .iter()
            .map(|part| match part {
                TemplatePart::Text(text) => text.clone(),
                TemplatePart::Alias(transformations) => {
                    transformed(alias.as_str().to_owned(), transformations)
                }
                TemplatePart::Claim(path, transformations) => claim(path)
                    .map(|value| transformed(value, transformations))
                    .unwrap_or_default(),
            })
            .collect()
    }
}

impl Transformation {
    fn parse(raw: &str) -> Result<Self, ValidationError> {
        match raw {
            syntax::LOWERCASE => Ok(Self::Lowercase),
            syntax::UPPERCASE => Ok(Self::Uppercase),
            syntax::LOCALPART => Ok(Self::Localpart),
            other => Err(ValidationError::malformed(
                syntax::FIELD,
                format!("unknown transformation `{other}`"),
            )),
        }
    }

    const fn as_str(self) -> &'static str {
        match self {
            Self::Lowercase => syntax::LOWERCASE,
            Self::Uppercase => syntax::UPPERCASE,
            Self::Localpart => syntax::LOCALPART,
        }
    }

    fn apply(self, value: &str) -> String {
        match self {
            Self::Lowercase => value.to_lowercase(),
            Self::Uppercase => value.to_uppercase(),
            Self::Localpart => value
                .split_once(syntax::EMAIL_DOMAIN)
                .map_or(value, |(local, _)| local)
                .to_owned(),
        }
    }
}

fn transformed(value: String, transformations: &[Transformation]) -> String {
    transformations
        .iter()
        .fold(value, |value, transformation| transformation.apply(&value))
}

fn text(raw: &str) -> Option<TemplatePart> {
    (!raw.is_empty()).then(|| TemplatePart::Text(raw.to_owned()))
}

fn parts(raw: &str) -> Result<Vec<TemplatePart>, ValidationError> {
    match raw.split_once(syntax::OPEN) {
        None => Ok(text(raw).into_iter().collect()),
        Some((before, after)) => {
            let (inner, rest) = after.split_once(syntax::CLOSE).ok_or_else(|| {
                ValidationError::malformed(syntax::FIELD, "a substitution is not closed")
            })?;
            Ok(text(before)
                .into_iter()
                .chain([substitution(inner)?])
                .chain(parts(rest)?)
                .collect())
        }
    }
}

fn substitution(inner: &str) -> Result<TemplatePart, ValidationError> {
    let mut pieces = inner.split(syntax::TRANSFORM_SEPARATOR).map(str::trim);
    let source = pieces.next().unwrap_or_default();
    let transformations = pieces
        .map(Transformation::parse)
        .collect::<Result<Vec<_>, _>>()?;
    if source == syntax::ALIAS {
        Ok(TemplatePart::Alias(transformations))
    } else if let Some(path) = source.strip_prefix(syntax::CLAIM_PREFIX) {
        Ok(TemplatePart::Claim(
            ClaimPath::parse(path)?,
            transformations,
        ))
    } else {
        Err(ValidationError::malformed(
            syntax::FIELD,
            format!("unknown substitution `{source}`"),
        ))
    }
}

impl fmt::Display for UsernameTemplate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let substitution = |source: String, transformations: &[Transformation]| {
            let transformations: String = transformations
                .iter()
                .flat_map(|transformation| [syntax::SPACED_SEPARATOR, transformation.as_str()])
                .collect();
            [
                syntax::OPEN,
                &source,
                &transformations,
                &syntax::CLOSE.to_string(),
            ]
            .concat()
        };
        self.0.iter().try_for_each(|part| match part {
            TemplatePart::Text(text) => f.write_str(text),
            TemplatePart::Alias(transformations) => {
                f.write_str(&substitution(syntax::ALIAS.to_owned(), transformations))
            }
            TemplatePart::Claim(path, transformations) => f.write_str(&substitution(
                [syntax::CLAIM_PREFIX, &path.to_string()].concat(),
                transformations,
            )),
        })
    }
}

impl TryFrom<String> for UsernameTemplate {
    type Error = ValidationError;

    fn try_from(raw: String) -> Result<Self, Self::Error> {
        Self::parse(&raw)
    }
}

impl From<UsernameTemplate> for String {
    fn from(template: UsernameTemplate) -> Self {
        template.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEMPLATE: &str = "${ALIAS}.${CLAIM.email | localpart | lowercase}";
    const SPACED: &str = "${ALIAS}.${CLAIM.email|localpart|lowercase}";
    const CORP: &str = "corp";
    const EMAIL: &str = "Jane.Doe@Corp.Example";
    const RENDERED: &str = "corp.jane.doe";
    const ALIAS_ONLY: &str = "corp.";
    const NESTED: &str = "user-${CLAIM.org\\.unit | uppercase}";
    const UNCLOSED: &str = "${ALIAS";
    const UNKNOWN_SOURCE: &str = "${USER}";
    const UNKNOWN_TRANSFORMATION: &str = "${ALIAS | reverse}";

    #[test]
    fn templates_render_the_alias_and_transformed_claims() {
        let template = UsernameTemplate::parse(TEMPLATE).unwrap();
        let alias = Alias::parse(CORP).unwrap();
        let rendered = template.render(&alias, |_| Some(EMAIL.to_owned()));
        assert_eq!(rendered, RENDERED);
        assert_eq!(template.render(&alias, |_| None), ALIAS_ONLY);
    }

    #[test]
    fn templates_read_back_in_canonical_form() {
        let spaced = UsernameTemplate::parse(SPACED).unwrap();
        assert_eq!(spaced.to_string(), TEMPLATE);
        let nested = UsernameTemplate::parse(NESTED).unwrap();
        assert_eq!(
            UsernameTemplate::parse(&nested.to_string()).unwrap(),
            nested
        );
    }

    #[test]
    fn malformed_templates_are_refused() {
        for raw in ["", UNCLOSED, UNKNOWN_SOURCE, UNKNOWN_TRANSFORMATION] {
            assert!(UsernameTemplate::parse(raw).is_err(), "{raw}");
        }
    }
}
