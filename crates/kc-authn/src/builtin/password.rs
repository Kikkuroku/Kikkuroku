use std::fmt;

use async_trait::async_trait;
use kc_core::{Factor, Verdict, after_success, password_expired, password_work, record_failure};
use kc_crypto::{HashVerifiers, PasswordHashing};
use kc_federation::{FederationError, FederationErrorKind, Lookup, PasswordCheck};
use kc_model::realm::BruteForceProtection;
use kc_model::vocabulary::required_action::UPDATE_PASSWORD;
use kc_model::{
    Alias, Credential, CredentialData, CredentialKind, Email, EventKind, LoginFailures, SecretHash,
    Timestamp, User, UserId, Username,
};

use super::webauthn::{
    conditional_passkey, passkey_verified, signed_in_with_passkey, verify_assertion,
};
use crate::error::{AuthError, AuthErrorKind, AuthResult};
use crate::form::Form;
use crate::outcome::{Message, Outcome, Page};
use crate::provider::{Authenticator, StepContext};
use crate::required_action::{ActionEvent, hash_password};
use crate::vocabulary::{event_detail, field, label, note};
use crate::webauthn::{Role, Verifier, answers_ceremony};

/// Verified for unknown users so that the response time does not reveal which usernames
/// exist.
const TIMING_DECOY: &str = "$argon2id$v=19$m=19456,t=2,p=1$c29tZXNhbHRzb21lc2FsdA$Zb1K4fWvhYqXY0vG0Vb0bWv0E8K1Q1rD1ekn3bqzQjM";

/// The username (or e-mail) and password form; with passkeys enabled in the realm it also
/// takes a passkey offered by the browser's autofill.
#[derive(Clone)]
pub struct UsernamePasswordForm {
    verifier: Verifier,
}

impl UsernamePasswordForm {
    pub fn new(verifier: Verifier) -> Self {
        Self { verifier }
    }
}

#[async_trait]
impl Authenticator for UsernamePasswordForm {
    fn requires_user(&self) -> bool {
        false
    }

    fn credential_kind(&self) -> Option<CredentialKind> {
        Some(CredentialKind::Password)
    }

    fn label(&self) -> Option<&'static str> {
        Some(label::PASSWORD)
    }

    async fn authenticate(&self, ctx: &StepContext<'_>) -> AuthResult<Outcome> {
        if signed_in_with_passkey(ctx) {
            return Ok(Outcome::Success(None));
        }
        login_page(ctx, username_hint(ctx), None).await
    }

    async fn action(&self, ctx: &StepContext<'_>, form: &Form) -> AuthResult<Outcome> {
        if ctx.realm.credentials.passkeys_enabled && answers_ceremony(form) {
            return match verify_assertion(ctx, self.verifier.as_ref(), Role::Passkey, None, form)
                .await?
            {
                Ok(user) => Ok(passkey_verified(user)),
                Err(refusal) => {
                    let page = login_page(ctx, None, Some(refusal.message)).await?;
                    Ok(refusal.then(page))
                }
            };
        }
        let Some(username) = form.get(field::USERNAME) else {
            return login_page(ctx, None, Some(Message::MissingUsername)).await;
        };
        let Some(password) = submitted_password(form) else {
            return login_page(
                ctx,
                Some(username.to_owned()),
                Some(Message::MissingPassword),
            )
            .await;
        };
        let user = find_user(ctx, username).await?;
        match check_password(ctx, user, password).await? {
            Ok(user) => Ok(password_verified(user)),
            Err(refusal) => {
                let page =
                    login_page(ctx, Some(username.to_owned()), Some(refusal.message)).await?;
                Ok(refusal.then(page))
            }
        }
    }
}

/// The name to fill in: the client's `login_hint`, else the name the user gave a step that
/// passed them on.
pub(super) fn username_hint(ctx: &StepContext<'_>) -> Option<String> {
    ctx.session
        .request
        .login_hint
        .clone()
        .or_else(|| ctx.session.notes.get(note::USERNAME_HINT).cloned())
}

async fn login_page(
    ctx: &StepContext<'_>,
    username: Option<String>,
    message: Option<Message>,
) -> AuthResult<Outcome> {
    let (passkey, notes) = conditional_passkey(ctx).await?;
    Ok(Outcome::Challenge {
        page: Page::Login {
            username,
            message,
            passkey,
        },
        notes,
    })
}

impl fmt::Debug for UsernamePasswordForm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UsernamePasswordForm")
            .finish_non_exhaustive()
    }
}

pub(super) fn password_verified(user: User) -> Outcome {
    Outcome::Verified {
        user: Some(user),
        kind: CredentialKind::Password,
    }
}

pub(super) fn submitted_password(form: &Form) -> Option<&str> {
    form.raw(field::PASSWORD)
        .filter(|password| !password.is_empty())
}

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
fn passes_over(err: &FederationError) -> bool {
    let passed = matches!(
        err.kind(),
        FederationErrorKind::Unavailable | FederationErrorKind::Conflict
    );
    if passed {
        tracing::warn!(error = %err, "user federation provider passed over");
    }
    passed
}

pub(super) async fn password_credential(
    ctx: &StepContext<'_>,
    user: &User,
) -> AuthResult<Option<Credential>> {
    Ok(ctx
        .tx
        .credentials()
        .list_for_user(ctx.realm.context(), user.id)
        .await?
        .into_iter()
        .find(|credential| password_of(credential).is_some()))
}

fn password_of(credential: &Credential) -> Option<&SecretHash> {
    match &credential.data {
        CredentialData::Password(hash) => Some(hash),
        _ => None,
    }
}

/// `user` when `password` is theirs, else the message to show. `None` stands for a name
/// nobody has; it takes the same work to reject. Users who are locked out are rejected like
/// wrong passwords, disabled users only once the password is right; failed attempts count
/// towards the realm's brute-force protection.
pub(super) async fn check_password(
    ctx: &StepContext<'_>,
    user: Option<User>,
    password: &str,
) -> AuthResult<Result<User, Refusal>> {
    let Some(user) = user else {
        verify(ctx.verifiers, decoy()?, password.to_owned()).await?;
        return Ok(Err(Message::InvalidCredentials.into()));
    };
    let realm = ctx.realm.context();
    let failures = ctx.tx.login_failures().get(realm, user.id).await?;
    if locked(failures.as_ref(), ctx.request.now) {
        verify(ctx.verifiers, decoy()?, password.to_owned()).await?;
        return Ok(Err(
            Refusal::from(Message::InvalidCredentials).for_user(&user)
        ));
    }
    let credential = password_credential(ctx, &user).await?;
    let federated = match ctx
        .federation
        .authenticate(ctx.tx, ctx.realm, &user, (password, credential.is_some()))
        .await
    {
        Ok(federated) => federated,
        Err(err) if passes_over(&err) => {
            return Ok(Err(
                Refusal::from(Message::InvalidCredentials).for_user(&user)
            ));
        }
        Err(err) => return Err(err.into()),
    };
    if let Some(check) = federated {
        return federated_password(ctx, user, failures, check).await;
    }
    let hash = match credential.as_ref().and_then(password_of) {
        Some(hash) => hash.clone(),
        None => decoy()?,
    };
    if !(verify(ctx.verifiers, hash, password.to_owned()).await? && credential.is_some()) {
        let lockout = record(ctx, &user, failures, Factor::First).await?;
        return Ok(Err(Refusal {
            message: Message::InvalidCredentials,
            lockout,
            user: Some(user.id),
        }));
    }
    if !user.enabled {
        return Ok(Err(Message::AccountDisabled.into()));
    }
    succeeded(ctx, &user, failures, Factor::First).await?;
    let expired = credential.as_ref().is_some_and(|credential| {
        password_expired(&ctx.realm.credentials.password, credential, ctx.request.now)
    });
    let user = if expired {
        require_new_password(ctx, user).await?
    } else {
        user
    };
    if let Some(outdated) = credential.filter(|credential| {
        password_of(credential).is_some_and(|hash| PasswordHashing::default().needs_rehash(hash))
    }) {
        rehash(ctx, outdated, password).await?;
    }
    Ok(Ok(user))
}

/// The answer to a password the federation provider of `user` found `valid` or not: failures
/// count towards brute-force protection as for local passwords; expiry and rehashing are the
/// provider's.
/// `user` when their provider takes `check` as their password; an expired one signs them in to
/// change it.
async fn federated_password(
    ctx: &StepContext<'_>,
    user: User,
    failures: Option<LoginFailures>,
    check: PasswordCheck,
) -> AuthResult<Result<User, Refusal>> {
    match check {
        PasswordCheck::Invalid => {
            let lockout = record(ctx, &user, failures, Factor::First).await?;
            Ok(Err(Refusal {
                message: Message::InvalidCredentials,
                lockout,
                user: Some(user.id),
            }))
        }
        PasswordCheck::Disabled => Ok(Err(Message::AccountDisabled.into())),
        PasswordCheck::Valid | PasswordCheck::Expired if !user.enabled => {
            Ok(Err(Message::AccountDisabled.into()))
        }
        PasswordCheck::Valid => {
            succeeded(ctx, &user, failures, Factor::First).await?;
            Ok(Ok(user))
        }
        PasswordCheck::Expired => {
            succeeded(ctx, &user, failures, Factor::First).await?;
            require_new_password(ctx, user).await.map(Ok)
        }
    }
}

/// `user` with `update-password` among their required actions, stored.
async fn require_new_password(ctx: &StepContext<'_>, user: User) -> AuthResult<User> {
    let update_password = Alias::parse(UPDATE_PASSWORD)
        .map_err(|err| AuthError::new(AuthErrorKind::Internal, err))?;
    if user.required_actions.contains(&update_password) {
        return Ok(user);
    }
    let required_actions = user
        .required_actions
        .iter()
        .cloned()
        .chain([update_password])
        .collect();
    Ok(ctx
        .tx
        .users()
        .update(User {
            required_actions,
            ..user
        })
        .await?)
}

/// Replaces a hash made with outdated parameters once the password is known to be right. When a
/// concurrent login rewrites the credential first, its hash stays and this login goes on.
async fn rehash(ctx: &StepContext<'_>, credential: Credential, password: &str) -> AuthResult<()> {
    let hash = hash_password(password.to_owned()).await?;
    let updated = Credential {
        data: CredentialData::Password(hash),
        ..credential
    };
    match ctx.tx.credentials().update(updated).await {
        Err(err) if !err.is_retryable() => Err(err.into()),
        _ => Ok(()),
    }
}

fn decoy() -> AuthResult<SecretHash> {
    SecretHash::from_phc(TIMING_DECOY).map_err(|err| AuthError::new(AuthErrorKind::Internal, err))
}

/// Checks `password` against `hash` off the async workers ([`password_work`]).
async fn verify(verifiers: &HashVerifiers, hash: SecretHash, password: String) -> AuthResult<bool> {
    let verifiers = verifiers.clone();
    password_work(move || verifiers.verify(&hash, &password))
        .await
        .map_err(AuthError::from)
}

/// Why a credential did not sign the user in: the message to show, and the lockout the
/// failure caused, if any.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Refusal {
    pub(super) message: Message,
    pub(super) lockout: Option<ActionEvent>,
    /// The user the refused answer was given for, when the name was theirs.
    pub(super) user: Option<UserId>,
}

impl Refusal {
    /// The outcome showing `page`, recording the lockout and naming the user.
    pub(super) fn then(self, page: Outcome) -> Outcome {
        page.recording(self.lockout).rejecting(self.user)
    }

    fn for_user(self, user: &User) -> Self {
        Self {
            user: Some(user.id),
            ..self
        }
    }
}

impl From<Message> for Refusal {
    fn from(message: Message) -> Self {
        Self {
            message,
            lockout: None,
            user: None,
        }
    }
}

/// Whether `failures` lock their user out now: a step then refuses the user's answers without
/// checking or counting them.
pub(crate) fn locked(failures: Option<&LoginFailures>, now: Timestamp) -> bool {
    failures.is_some_and(|failures| failures.is_locked(now))
}

/// Clears from `user`'s failures what a successful check of `factor` proves.
pub(crate) async fn succeeded(
    ctx: &StepContext<'_>,
    user: &User,
    failures: Option<LoginFailures>,
    factor: Factor,
) -> AuthResult<()> {
    let Some(previous) = failures else {
        return Ok(());
    };
    match after_success(&previous, factor) {
        Some(kept) => {
            ctx.tx.login_failures().put(kept).await?;
        }
        None => {
            ctx.tx
                .login_failures()
                .delete(ctx.realm.context(), user.id)
                .await?;
        }
    }
    Ok(())
}

/// Counts a failed attempt and disables the user when the realm's policy says so; returns the
/// lockout the failure caused.
pub(crate) async fn record(
    ctx: &StepContext<'_>,
    user: &User,
    previous: Option<LoginFailures>,
    factor: Factor,
) -> AuthResult<Option<ActionEvent>> {
    let BruteForceProtection::Enabled(policy) = &ctx.realm.brute_force else {
        return Ok(None);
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
    let failures = ctx.tx.login_failures().put(failures).await?;
    if verdict == Verdict::PermanentlyLocked {
        ctx.tx
            .users()
            .update(User {
                enabled: false,
                ..user.clone()
            })
            .await?;
    }
    Ok(lockout(user, &failures, verdict))
}

/// The event of the lockout `verdict` stands for.
fn lockout(user: &User, failures: &LoginFailures, verdict: Verdict) -> Option<ActionEvent> {
    let event = |kind| {
        ActionEvent::new(kind)
            .for_user(user.id)
            .with_detail(event_detail::NUM_FAILURES, failures.failures.to_string())
    };
    match verdict {
        Verdict::Allowed => None,
        Verdict::LockedUntil(until) => Some(
            event(EventKind::UserDisabledByTemporaryLockout)
                .with_detail(event_detail::NOT_BEFORE, until.to_rfc3339()),
        ),
        Verdict::PermanentlyLocked => Some(event(EventKind::UserDisabledByPermanentLockout)),
    }
}
