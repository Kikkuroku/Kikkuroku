//! Forms of user profile attributes: registration, profile updates and reviews of brokered
//! profiles.

use kc_core::user_profile::Access;
use kc_core::{AttributeChanges, MemberDomains, ProfileTarget, UserProfile, taken_identities};
use kc_model::{Realm, User};
use kc_storage::TenantTransaction;

use crate::error::AuthResult;
use crate::form::Form;
use crate::outcome::{FormError, FormField};

/// The inputs of the attributes `target` may edit, filled in with `values`.
pub fn fields(
    profile: &UserProfile<'_>,
    target: ProfileTarget<'_>,
    values: &AttributeChanges,
) -> Vec<FormField> {
    profile
        .attributes(target)
        .into_iter()
        .filter(|found| found.access.is_editable())
        .map(|found| FormField {
            name: found.name().to_owned(),
            label: found.definition.display_name.clone(),
            required: found.access == Access::Required,
            value: values
                .get(found.name())
                .and_then(<[String]>::first)
                .cloned(),
        })
        .collect()
}

/// The values submitted in `form` for the attributes `target` may edit.
pub fn submitted(
    profile: &UserProfile<'_>,
    target: ProfileTarget<'_>,
    form: &Form,
) -> AttributeChanges {
    profile
        .attributes(target)
        .into_iter()
        .filter(|found| found.access.is_editable())
        .filter_map(|found| {
            form.get(found.name())
                .map(|value| (found.name().to_owned(), vec![value.to_owned()]))
        })
        .collect()
}

/// Errors for the username and e-mail address of `user` that other users have, and for an
/// e-mail address outside the domains of the organizations managing `user`; a taken username
/// is reported on the e-mail field when the e-mail is the username.
pub async fn rejected(
    tx: &dyn TenantTransaction,
    realm: &Realm,
    user: &User,
) -> AuthResult<Vec<FormError>> {
    let outside = MemberDomains::of_member(tx, realm, user).await?.check(user);
    Ok(outside
        .into_iter()
        .chain(taken_identities(tx, realm, user).await?)
        .map(FormError::Attribute)
        .collect())
}
