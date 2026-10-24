//! The realm's texts per locale a document carries, checked like the admin API checks them.

use kc_model::validation::{FieldPath, Validated};
use kc_model::{Locale, LocalizedTexts, StringMap};

use super::entities::Context;
use super::written::Written;
use crate::representation::LocalizedTextsRepresentation;

impl Context<'_> {
    /// The texts of `locale` at `field`, replacing the realm's.
    pub(super) fn texts(
        &self,
        field: &FieldPath,
        locale: &Locale,
        texts: &StringMap,
    ) -> Validated<Written<LocalizedTexts>> {
        let current = self.snapshot.localization.get(locale).cloned();
        let base = current
            .clone()
            .unwrap_or_else(|| LocalizedTexts::new(self.snapshot.realm.context(), locale.clone()));
        LocalizedTextsRepresentation {
            texts: texts.clone(),
        }
        .apply_at(base, field)
        .map(|texts| Written::whole(texts, current))
    }
}
