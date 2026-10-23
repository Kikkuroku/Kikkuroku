use async_trait::async_trait;
use futures::{TryStreamExt, stream};
use kc_core::user_profile::{Access, NewUser};
use kc_core::{
    AttributeChanges, FieldError, FieldErrorKind, ProfileContext, ProfileTarget, ProfileUpdate,
    UserProfile, password_violations,
};
use kc_model::realm::EmailUsage;
use kc_model::vocabulary::attribute;
use kc_model::{User, UserId};

use crate::error::{AuthError, AuthErrorKind, AuthResult};
use crate::form::Form;
use crate::outcome::{FormError, FormField, Message, Page};
use crate::provider::{FormAction, FormPage, StepContext};
use crate::required_action::{PasswordProblem, confirmed_password, store_password};
use crate::vocabulary::{REGISTERED_USER, field};

/// The registration form: the attributes the realm's user profile lets new users fill in, and
/// a password.
#[derive(Debug, Clone, Copy, Default)]
pub struct RegistrationPage;

impl FormPage for RegistrationPage {
    fn page(
        &self,
        ctx: &StepContext<'_>,
        submitted: Option<&Form>,
        errors: Vec<FormError>,
    ) -> Page {
        let profile = UserProfile::for_realm(ctx.realm, ProfileContext::Registration);
        let attributes = profile
            .attributes(new_user(ctx))
            .into_iter()
            .filter(|attribute| attribute.access.is_editable())
            .map(|attribute| FormField {
                name: attribute.name().to_owned(),
                label: attribute.definition.display_name.clone(),
                required: attribute.access == Access::Required,
                value: match submitted {
                    Some(form) => form.get(attribute.name()).map(str::to_owned),
                    None => hint(ctx, attribute.name()),
                },
            })
            .collect();
        Page::Register { attributes, errors }
    }
}

/// What the authorization request suggests for the attribute `name` of a new account: its
/// `login_hint` as e-mail address, e.g. the address an invitation was sent to.
fn hint(ctx: &StepContext<'_>, name: &str) -> Option<String> {
    (name == attribute::EMAIL)
        .then(|| ctx.session.request.login_hint.clone())
        .flatten()
}

/// Creates the user from the profile attributes of the registration form, validated by the
/// realm's user profile; taken usernames and e-mail addresses are reported on their fields.
/// The new user gets the realm's default required actions and groups.
#[derive(Debug, Clone, Copy, Default)]
pub struct RegistrationUserCreation;

#[async_trait]
impl FormAction for RegistrationUserCreation {
    async fn validate(&self, ctx: &StepContext<'_>, form: &Form) -> AuthResult<Vec<FormError>> {
        match registered(ctx, form) {
            Ok(update) => taken(ctx, update.user()).await,
            Err(errors) => Ok(errors.into_iter().map(FormError::Attribute).collect()),
        }
    }

    async fn success(&self, ctx: &StepContext<'_>, form: &Form) -> AuthResult<Option<User>> {
        let user = registered(ctx, form)
            .map(ProfileUpdate::into_user)
            .map_err(|_| changed_form())?;
        let realm = ctx.realm.context();
        let defaults = ctx
            .tx
            .required_actions()
            .list(realm)
            .await?
            .into_iter()
            .filter(|action| action.enabled && action.default_action)
            .map(|action| action.alias);
        let user = ctx
            .tx
            .users()
            .create(defaults.fold(user, User::with_required_action))
            .await?;
        stream::iter(ctx.realm.defaults.group_ids.iter().copied().map(Ok))
            .try_for_each(|group| ctx.tx.users().join_group(realm, user.id, group))
            .await?;
        Ok(Some(user))
    }
}

/// Sets the password of the registration form. It is checked against the realm's password
/// policy once the profile attributes are valid; until then only its presence and confirmation
/// are.
#[derive(Debug, Clone, Copy, Default)]
pub struct RegistrationPassword;

#[async_trait]
impl FormAction for RegistrationPassword {
    async fn validate(&self, ctx: &StepContext<'_>, form: &Form) -> AuthResult<Vec<FormError>> {
        let problem = confirmed_password(form, field::PASSWORD).err().or_else(|| {
            let password = form.raw(field::PASSWORD).unwrap_or_default();
            registered(ctx, form)
                .ok()
                .map(|update| {
                    password_violations(&ctx.realm.credentials.password, password, update.user())
                })
                .filter(|violations| !violations.is_empty())
                .map(PasswordProblem::Policy)
        });
        Ok(match problem {
            None => Vec::new(),
            Some(PasswordProblem::Missing) => vec![FormError::Field {
                field: field::PASSWORD,
                message: Message::MissingPassword,
            }],
            Some(PasswordProblem::Mismatch) => vec![FormError::Field {
                field: field::PASSWORD_CONFIRM,
                message: Message::PasswordMismatch,
            }],
            Some(PasswordProblem::Policy(violations)) => violations
                .into_iter()
                .map(|violation| FormError::Policy {
                    field: field::PASSWORD,
                    violation,
                })
                .collect(),
        })
    }

    async fn success(&self, ctx: &StepContext<'_>, form: &Form) -> AuthResult<Option<User>> {
        let (Some(user), Ok(password)) = (ctx.user, confirmed_password(form, field::PASSWORD))
        else {
            return Err(changed_form());
        };
        store_password(ctx.tx, user, password, ctx.request.now).await?;
        Ok(None)
    }
}

/// The user the registration creates; their id follows from the authentication session.
fn new_user<'a>(ctx: &StepContext<'_>) -> ProfileTarget<'a> {
    ProfileTarget::New(NewUser {
        id: UserId::derived(ctx.session.id, REGISTERED_USER),
        realm: ctx.realm.context(),
        created_at: ctx.request.now,
    })
}

/// The profile attributes of `form` applied to the new user, or what is wrong with them.
fn registered(ctx: &StepContext<'_>, form: &Form) -> Result<ProfileUpdate, Vec<FieldError>> {
    let profile = UserProfile::for_realm(ctx.realm, ProfileContext::Registration);
    let target = new_user(ctx);
    let changes = profile
        .attributes(target)
        .into_iter()
        .filter(|attribute| attribute.access.is_editable())
        .filter_map(|attribute| {
            form.get(attribute.name())
                .map(|value| (attribute.name().to_owned(), vec![value.to_owned()]))
        })
        .collect::<AttributeChanges>();
    profile.validate(target, &changes)
}

/// Errors for the username and e-mail address of `user` that other users have; a taken
/// username is reported on the e-mail field when the e-mail is the username.
async fn taken(ctx: &StepContext<'_>, user: &User) -> AuthResult<Vec<FormError>> {
    let realm = ctx.realm.context();
    let users = ctx.tx.users();
    let username_taken = users
        .get_by_username(realm, &user.username)
        .await?
        .is_some();
    let email_taken = match user.email_address() {
        Some(address) if ctx.realm.login.email.requires_unique_email() => {
            users.get_by_email(realm, address).await?.is_some()
        }
        _ => false,
    };
    let email_is_username = ctx.realm.login.email == EmailUsage::AsUsername;
    let in_use =
        |name: &str| FormError::Attribute(FieldError::new(name, FieldErrorKind::AlreadyInUse));
    Ok([
        (username_taken && !email_is_username).then(|| in_use(attribute::USERNAME)),
        (email_taken || (username_taken && email_is_username)).then(|| in_use(attribute::EMAIL)),
    ]
    .into_iter()
    .flatten()
    .collect())
}

/// The form accepted by every action no longer validates when they act on it.
fn changed_form() -> AuthError {
    AuthError::new(AuthErrorKind::Internal, CHANGED_FORM)
}

const CHANGED_FORM: &str = "the registration form no longer validates";
