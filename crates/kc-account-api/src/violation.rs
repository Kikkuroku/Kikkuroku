//! The account API's own violations; [`kc_model::Invalid`] covers those any input may have.

use crate::vocabulary::violation::{key, template};

kc_model::violations! {
    keys: key, templates: template;
    /// Why the account API refuses a field, beyond invalid values.
    pub enum Refusal {
        MissingCredentialLabel = MISSING_CREDENTIAL_LABEL,
        CredentialLabelTooLong { max: usize } = CREDENTIAL_LABEL_TOO_LONG,
        /// The provider of an organization the user is a managed member of.
        BoundToOrganization = BOUND_TO_ORGANIZATION,
        /// Unlinking would leave the user without a way to sign in.
        LastSignInMethod = LAST_SIGN_IN_METHOD,
    }
}
