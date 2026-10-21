use async_trait::async_trait;
use kc_core::{Factor, Verdict, record_failure};
use kc_crypto::verify_password;
use kc_model::realm::BruteForceProtection;
use kc_model::{CredentialData, Email, LoginFailures, SecretHash, User, Username};

use crate::error::{AuthError, AuthErrorKind, AuthResult};
use crate::form::Form;
use crate::outcome::{Message, Outcome, Page};
use crate::provider::{Authenticator, StepContext};
use crate::vocabulary::field;

/// Verified for unknown users so that the response time does not reveal which usernames
/// exist.
const TIMING_DECOY: &str = "$argon2id$v=19$m=19456,t=2,p=1$c29tZXNhbHRzb21lc2FsdA$Zb1K4fWvhYqXY0vG0Vb0bWv0E8K1Q1rD1ekn3bqzQjM";

/// The username (or e-mail) and password form.
#[derive(Debug, Clone, Copy, Default)]
pub struct UsernamePasswordForm;

#[async_trait]
impl Authenticator for UsernamePasswordForm {
    fn requires_user(&self) -> bool {
        false
    }

    async fn authenticate(&self, ctx: &StepContext<'_>) -> AuthResult<Outcome> {
        Ok(login_page(ctx.session.request.login_hint.clone(), None))
    }

    async fn action(&self, ctx: &StepContext<'_>, form: &Form) -> AuthResult<Outcome> {
        let Some(username) = form.get(field::USERNAME) else {
            return Ok(login_page(None, Some(Message::MissingUsername)));
        };
        let retry = |message| login_page(Some(username.to_owned()), Some(message));
        let Some(password) = submitted_password(form) else {
            return Ok(retry(Message::MissingPassword));
        };
        let user = find_user(ctx, username).await?;
        Ok(check_password(ctx, user, password)
            .await?
            .map_or_else(retry, |user| Outcome::Success(Some(user))))
    }
}

fn login_page(username: Option<String>, message: Option<Message>) -> Outcome {
    Outcome::Challenge(Page::Login { username, message })
}

pub(super) fn submitted_password(form: &Form) -> Option<&str> {
    form.raw(field::PASSWORD)
        .filter(|password| !password.is_empty())
}

/// The user called `name`, or with that e-mail when the realm allows logging in with it.
pub(super) async fn find_user(ctx: &StepContext<'_>, name: &str) -> AuthResult<Option<User>> {
    let realm = ctx.realm.context();
    let by_name = match Username::parse(name) {
        Ok(username) => ctx.tx.users().get_by_username(realm, &username).await?,
        Err(_) => None,
    };
    if by_name.is_some() || !ctx.realm.login.email.allows_login_with_email() {
        return Ok(by_name);
    }
    match Email::parse(name) {
        Ok(email) => Ok(ctx.tx.users().get_by_email(realm, &email).await?),
        Err(_) => Ok(None),
    }
}

pub(super) async fn password_hash(
    ctx: &StepContext<'_>,
    user: &User,
) -> AuthResult<Option<SecretHash>> {
    Ok(ctx
        .tx
        .credentials()
        .list_for_user(ctx.realm.context(), user.id)
        .await?
        .into_iter()
        .find_map(|credential| match credential.data {
            CredentialData::Password(hash) => Some(hash),
            _ => None,
        }))
}

/// `user` when `password` is theirs, else the message to show. `None` stands for a name
/// nobody has; it takes the same work to reject. Users who are locked out are rejected like
/// wrong passwords, disabled users only once the password is right; failed attempts count
/// towards the realm's brute-force protection.
pub(super) async fn check_password(
    ctx: &StepContext<'_>,
    user: Option<User>,
    password: &str,
) -> AuthResult<Result<User, Message>> {
    let Some(user) = user else {
        verify(decoy()?, password.to_owned()).await?;
        return Ok(Err(Message::InvalidCredentials));
    };
    let realm = ctx.realm.context();
    let failures = ctx.tx.login_failures().get(realm, user.id).await?;
    if failures
        .as_ref()
        .is_some_and(|failures| failures.is_locked(ctx.request.now))
    {
        verify(decoy()?, password.to_owned()).await?;
        return Ok(Err(Message::InvalidCredentials));
    }
    let (hash, stored) = match password_hash(ctx, &user).await? {
        Some(hash) => (hash, true),
        None => (decoy()?, false),
    };
    if !(verify(hash, password.to_owned()).await? && stored) {
        record(ctx, &user, failures, Factor::First).await?;
        return Ok(Err(Message::InvalidCredentials));
    }
    if !user.enabled {
        return Ok(Err(Message::AccountDisabled));
    }
    if failures.is_some() {
        ctx.tx.login_failures().delete(realm, user.id).await?;
    }
    Ok(Ok(user))
}

fn decoy() -> AuthResult<SecretHash> {
    SecretHash::from_phc(TIMING_DECOY).map_err(|err| AuthError::new(AuthErrorKind::Internal, err))
}

/// Argon2 off the async workers.
async fn verify(hash: SecretHash, password: String) -> AuthResult<bool> {
    tokio::task::spawn_blocking(move || verify_password(&hash, &password))
        .await
        .map_err(|err| AuthError::new(AuthErrorKind::Internal, err))
}

/// Counts a failed attempt and disables the user when the realm's policy says so.
pub(crate) async fn record(
    ctx: &StepContext<'_>,
    user: &User,
    previous: Option<LoginFailures>,
    factor: Factor,
) -> AuthResult<()> {
    let BruteForceProtection::Enabled(policy) = &ctx.realm.brute_force else {
        return Ok(());
    };
    let realm = ctx.realm.context();
    let previous = previous.unwrap_or_else(|| LoginFailures::none(realm, user.id));
    let (failures, verdict) = record_failure(
        previous,
        policy,
        factor,
        ctx.request.ip_address,
        ctx.request.now,
    );
    ctx.tx.login_failures().put(failures).await?;
    if verdict == Verdict::PermanentlyLocked {
        ctx.tx
            .users()
            .update(User {
                enabled: false,
                ..user.clone()
            })
            .await?;
    }
    Ok(())
}
