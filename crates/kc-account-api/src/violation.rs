//! The account API's own violations; [`kc_model::Invalid`] covers those any input may have.

use crate::vocabulary::violation::{key, template};

kc_model::violations! {
    keys: key, templates: template;
    /// Why the account API refuses a field, beyond invalid values.
    pub enum Refusal {
        MissingCredentialLabel = MISSING_CREDENTIAL_LABEL,
        CredentialLabelTooLong { max: usize } = CREDENTIAL_LABEL_TOO_LONG,
    }
}
