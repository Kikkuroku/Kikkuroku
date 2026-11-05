//! The organization whose look a login's pages show.

use kc_login::{Login, Outcome};
use kc_model::Organization;

use crate::context::RealmRequest;
use crate::error::ApiError;

/// The organization the login is for, when its page shows the organization's theme: the realm
/// has organizations, the organization is enabled and its theme sets anything.
pub(super) async fn of(
    request: &RealmRequest,
    login: &Login,
) -> Result<Option<Organization>, ApiError> {
    let page = matches!(login.outcome, Outcome::Page { .. });
    let Some(alias) = login
        .organization
        .as_ref()
        .filter(|_| page && request.realm.organizations_enabled)
    else {
        return Ok(None);
    };
    Ok(request
        .tx
        .organizations()
        .get_by_alias(request.realm.context(), alias)
        .await?
        .filter(|organization| organization.enabled && !organization.theme.is_unset()))
}
