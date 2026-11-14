use kc_federation::{FederationError, FederationErrorKind, Lookup};
use kc_model::{Email, User, Username};

use crate::error::AuthResult;
use crate::provider::StepContext;

/// The user called `name`, or with that e-mail when the realm allows logging in with it.
/// Imported users are refreshed from their federation provider; a name the realm does not know
/// is looked up at its providers, and the user found there imported.
pub(crate) async fn find_user(ctx: &StepContext<'_>, name: &str) -> AuthResult<Option<User>> {
    let username = Username::parse(name).ok();
    let email = Email::parse(name)
        .ok()
        .filter(|_| ctx.realm.login.email.allows_login_with_email());
    if let Some(user) = local_user(ctx, username.as_ref(), email.as_ref()).await? {
        match ctx
            .federation
            .refresh(ctx.tx, ctx.realm, user.clone())
            .await
        {
            Ok(refreshed) => Ok(refreshed),
            Err(err) if passes_over(&err) => Ok(Some(user)),
            Err(err) => Err(err.into()),
        }
    } else {
        let lookups: Vec<Lookup<'_>> = username
            .iter()
            .map(Lookup::Username)
            .chain(email.iter().map(Lookup::Email))
            .collect();
        match ctx
            .federation
            .import(ctx.tx, ctx.realm, &lookups, ctx.request.now)
            .await
        {
            Ok(imported) => Ok(imported),
            Err(err) if passes_over(&err) => Ok(None),
            Err(err) => Err(err.into()),
        }
    }
}

async fn local_user(
    ctx: &StepContext<'_>,
    username: Option<&Username>,
    email: Option<&Email>,
) -> AuthResult<Option<User>> {
    let realm = ctx.realm.context();
    let by_name = match username {
        Some(username) => ctx.tx.users().get_by_username(realm, username).await?,
        None => None,
    };
    match (by_name, email) {
        (Some(user), _) => Ok(Some(user)),
        (None, Some(email)) => Ok(ctx.tx.users().get_by_email(realm, email).await?),
        (None, None) => Ok(None),
    }
}

/// Whether a login goes on without the provider that failed with `err`: an unreachable one, or
/// one whose user clashes with another of the realm. Logged as a warning.
pub(super) fn passes_over(err: &FederationError) -> bool {
    let passed = matches!(
        err.kind(),
        FederationErrorKind::Unavailable | FederationErrorKind::Conflict
    );
    if passed {
        tracing::warn!(error = %err, "user federation provider passed over");
    }
    passed
}
