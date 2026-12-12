use async_trait::async_trait;
use futures::{TryStreamExt, stream};
use kc_core::user_profile::NewUser;
use kc_core::{
    AttributeChanges, FieldError, ProfileContext, ProfileTarget, ProfileUpdate, UserProfile,
    breach_violation, password_violations, within_quota,
};
use kc_federation::PasswordHandling;
use kc_model::vocabulary::{attribute, authenticator};
use kc_model::{AuthenticationSessionId, FlowStep, Quota, Requirement, StepAction, User, UserId};

use crate::error::{AuthError, AuthErrorKind, AuthResult};
use crate::form::Form;
use crate::human::Widget;
use crate::outcome::{FormError, Message, Page};
use crate::profile_form;
use crate::provider::{FormAction, FormPage, Provider, StepContext};
use crate::required_action::{PasswordProblem, confirmed_password, store_password};
use crate::vocabulary::{REGISTERED_USER, field};

use super::invited::another_address;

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
        let profile = registration_profile(ctx);
        let target = new_user(ctx);
        let values = match submitted {
            Some(form) => profile_form::submitted(&profile, target, form),
            None => hints(ctx),
        };
        Page::Register {
            attributes: profile_form::fields(&profile, target, &values),
            terms: asks_for_terms(ctx.step),
            human_check: human_check(ctx, ctx.step).map(Box::new),
            errors,
        }
    }
}

/// The human check a required action of the form sub-flow `form` runs, if one does.
fn human_check(ctx: &StepContext<'_>, form: &FlowStep) -> Option<Widget> {
    match &form.action {
        StepAction::SubFlow(sub_flow) => sub_flow
            .steps
            .iter()
            .filter(|step| step.requirement == Requirement::Required)
            .find_map(|step| match &step.action {
                StepAction::Authenticator { provider, config } => {
                    match ctx.registry.get(provider) {
                        Some(Provider::FormAction(action)) => action.human_check(config.as_ref()),
                        _ => None,
                    }
                }
                StepAction::SubFlow(_) => None,
            }),
        StepAction::Authenticator { .. } => None,
    }
}

/// Whether the form sub-flow `form` has a required terms and conditions step; form sub-flows
/// run their required steps only.
fn asks_for_terms(form: &FlowStep) -> bool {
    match &form.action {
        StepAction::SubFlow(sub_flow) => sub_flow.steps.iter().any(|step| {
            step.requirement == Requirement::Required
                && matches!(&step.action, StepAction::Authenticator { provider, .. }
                    if provider.as_str() == authenticator::REGISTRATION_TERMS_AND_CONDITIONS)
        }),
        StepAction::Authenticator { .. } => false,
    }
}

/// Asks the user to accept the terms and conditions before the account is created.
#[derive(Debug, Clone, Copy, Default)]
pub struct RegistrationTerms;

#[async_trait]
impl FormAction for RegistrationTerms {
    async fn validate(&self, _: &StepContext<'_>, form: &Form) -> AuthResult<Vec<FormError>> {
        Ok(if form.get(field::TERMS_ACCEPTED).is_some() {
            Vec::new()
        } else {
            vec![FormError::Field {
                field: field::TERMS_ACCEPTED,
                message: Message::TermsRequired,
            }]
        })
    }

    async fn success(&self, _: &StepContext<'_>, _: &Form) -> AuthResult<Option<User>> {
        Ok(None)
    }
}

/// What the authorization request suggests for a new account: its `login_hint` as e-mail
/// address, e.g. the address an invitation was sent to.
fn hints(ctx: &StepContext<'_>) -> AttributeChanges {
    ctx.session
        .request
        .login_hint
        .iter()
        .map(|hint| (attribute::EMAIL.to_owned(), vec![hint.clone()]))
        .collect()
}

/// Creates the user from the profile attributes of the registration form, validated by the
/// realm's user profile; taken usernames and e-mail addresses are reported on their fields.
/// The new user gets the realm's default required actions and groups.
#[derive(Debug, Clone, Copy, Default)]
pub struct RegistrationUserCreation;

#[async_trait]
impl FormAction for RegistrationUserCreation {
    async fn validate(&self, ctx: &StepContext<'_>, form: &Form) -> AuthResult<Vec<FormError>> {
        if within_quota(ctx.tx, ctx.quotas, Quota::Users, 1)
            .await?
            .is_err()
        {
            return Ok(vec![FormError::Field {
                field: field::USERNAME,
                message: Message::RegistrationNotAllowed,
            }]);
        }
        match registered(ctx, form).await {
            Ok(update) => Ok(another_address(ctx.session, update.user())
                .into_iter()
                .chain(profile_form::rejected(ctx.tx, ctx.realm, update.user()).await?)
                .collect()),
            Err(errors) => Ok(errors.into_iter().map(FormError::Attribute).collect()),
        }
    }

    async fn success(&self, ctx: &StepContext<'_>, form: &Form) -> AuthResult<Option<User>> {
        let user = registered(ctx, form)
            .await
            .map(ProfileUpdate::into_user)
            .ok()
            .filter(|user| another_address(ctx.session, user).is_none())
            .ok_or_else(changed_form)?;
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
            .federation
            .adopt(
                ctx.tx,
                ctx.realm,
                defaults.fold(user, User::with_required_action),
            )
            .await?;
        let user = ctx.tx.users().create(user).await?;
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
        let confirmed = confirmed_password(form, field::PASSWORD).err();
        let registered = match confirmed {
            Some(_) => None,
            None => registered(ctx, form).await.ok(),
        };
        let password = form.raw(field::PASSWORD).unwrap_or_default();
        let policy = &ctx.realm.credentials.password;
        let profile_valid = registered.is_some();
        let problem = confirmed.or_else(|| {
            registered
                .map(|update| password_violations(policy, password, update.user()))
                .filter(|violations| !violations.is_empty())
                .map(PasswordProblem::Policy)
        });
        let problem = match problem {
            None if profile_valid => breach_violation(policy, ctx.breaches, password)
                .await
                .map(|breached| PasswordProblem::Policy(vec![breached])),
            problem => problem,
        };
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
        match ctx
            .federation
            .locked(ctx.tx, ctx.realm, user)
            .await?
            .password
        {
            PasswordHandling::Provider => {
                ctx.federation
                    .write_password(ctx.tx, ctx.realm, user, password)
                    .await?;
            }
            PasswordHandling::Realm | PasswordHandling::Locked => {
                store_password(ctx.tx, user, password, ctx.request.now).await?;
            }
        }
        Ok(None)
    }
}

fn registration_profile<'a>(ctx: &StepContext<'a>) -> UserProfile<'a> {
    UserProfile::for_realm(ctx.realm, ProfileContext::Registration)
        .with_requested_scopes(ctx.scopes)
        .with_validators(ctx.validators)
}

/// The id of the user a registration in `session` creates.
pub fn registered_user_id(session: AuthenticationSessionId) -> UserId {
    UserId::derived(session, REGISTERED_USER)
}

/// The user the registration creates; their id follows from the authentication session.
fn new_user<'a>(ctx: &StepContext<'_>) -> ProfileTarget<'a> {
    ProfileTarget::New(NewUser {
        id: registered_user_id(ctx.session.id),
        realm: ctx.realm.context(),
        created_at: ctx.request.now,
    })
}

/// The profile attributes of `form` applied to the new user, or what is wrong with them.
async fn registered(ctx: &StepContext<'_>, form: &Form) -> Result<ProfileUpdate, Vec<FieldError>> {
    let profile = registration_profile(ctx);
    let target = new_user(ctx);
    profile
        .validate_checked(
            ctx.tx,
            target,
            &profile_form::submitted(&profile, target, form),
        )
        .await
}

/// The form accepted by every action no longer validates when they act on it.
fn changed_form() -> AuthError {
    AuthError::new(AuthErrorKind::Internal, CHANGED_FORM)
}

const CHANGED_FORM: &str = "the registration form no longer validates";
