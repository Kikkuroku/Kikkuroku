use kc_model::validation::{FieldPath, NotBlank, Refused, Rule, Validated, validated};
use kc_model::{Invalid, LocalizedTexts, StringMap};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::vocabulary::field;
use crate::vocabulary::limit::{MESSAGE_KEY, MESSAGE_TEXT, MESSAGES};

/// The realm's texts of one locale, by message key; they replace the built-in texts of its pages
/// and e-mails.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LocalizedTextsRepresentation {
    pub texts: StringMap,
}

/// One text of a locale.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LocalizedTextRepresentation {
    pub text: String,
}

impl From<&LocalizedTexts> for LocalizedTextsRepresentation {
    fn from(texts: &LocalizedTexts) -> Self {
        Self {
            texts: texts.texts.clone(),
        }
    }
}

impl LocalizedTextsRepresentation {
    /// `base` holding these texts: at most [`MESSAGES`], keys not blank and within
    /// [`MESSAGE_KEY`], texts within [`MESSAGE_TEXT`].
    pub fn apply(self, base: LocalizedTexts) -> Validated<LocalizedTexts> {
        self.apply_at(base, &FieldPath::member(field::TEXTS))
    }

    /// [`Self::apply`] with the texts at `at`.
    pub(crate) fn apply_at(
        self,
        base: LocalizedTexts,
        at: &FieldPath,
    ) -> Validated<LocalizedTexts> {
        let count = MESSAGES.check(&self.texts.len()).err().map(|broken| {
            Refused::new(
                at.clone(),
                Invalid::TooMany {
                    max: broken.limit(),
                },
            )
        });
        let entries = self.texts.iter().flat_map(|(key, text)| {
            let key_at = at.at(key.as_str());
            let blank = NotBlank
                .check(key.as_str())
                .err()
                .map(|_| Refused::new(key_at.clone(), Invalid::Empty));
            let long_key = MESSAGE_KEY.refused(key.as_str(), key_at.clone(), Invalid::length);
            let long_text = MESSAGE_TEXT.refused(text.as_str(), key_at, Invalid::length);
            blank.into_iter().chain(long_key).chain(long_text)
        });
        let refusals: Vec<Refused> = count.into_iter().chain(entries).collect();
        validated(
            LocalizedTexts {
                texts: self.texts,
                ..base
            },
            refusals,
        )
    }
}
