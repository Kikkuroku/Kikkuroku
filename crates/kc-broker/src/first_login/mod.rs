//! First broker login: the flow steps that create or link the account of an identity no
//! account is linked to yet.

mod create;
mod email;
mod existing;
mod link;
mod review;

use std::sync::Arc;

use kc_authn::{
    AuthError, AuthErrorKind, AuthResult, Failure, Outcome, Provider, Registry, StepContext,
};
use kc_model::vocabulary::authenticator;
use kc_model::{AuthenticationSession, ProviderId, StringMap, UserId};
use serde::{Deserialize, Serialize};

pub use self::create::CreateUserIfUnique;
pub use self::email::EmailVerification;
pub use self::link::{AutoLink, ConfirmLink};
pub use self::review::ReviewProfile;
use crate::error::BrokerResult;
use crate::identity::BrokeredIdentity;
use crate::login::{record, with_record, without};
use crate::mapper::MappedUser;
use crate::tokens::ProviderTokens;
use crate::vocabulary::note;

/// A brokered identity no account is linked to yet, while the first broker login flow runs for
/// it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirstLogin {
    pub identity: BrokeredIdentity,
    /// What a new account gets: what the import mappers made of the identity, as the user
    /// reviewed it.
    pub profile: MappedUser,
    /// The account with the profile's e-mail or username, once a step found it.
    pub existing: Option<Existing>,
    pub review: Review,
}

/// An account that has an attribute a new account would get.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Existing {
    pub user: UserId,
    pub duplicate: DuplicateAttribute,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DuplicateAttribute {
    Email,
    Username,
}

/// Whether the profile is reviewed as the step is configured or because the user asked to.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Review {
    #[default]
    AsConfigured,
    Requested,
}

impl FirstLogin {
    pub fn new(identity: BrokeredIdentity, profile: MappedUser) -> Self {
        Self {
            identity,
            profile,
            existing: None,
            review: Review::AsConfigured,
        }
    }

    #[must_use]
    pub fn with_existing(self, existing: Existing) -> Self {
        Self {
            existing: Some(existing),
            ..self
        }
    }

    /// Back to reviewing the profile, forgetting the account found for it.
    #[must_use]
    pub fn reviewing(self) -> Self {
        Self {
            existing: None,
            review: Review::Requested,
            ..self
        }
    }
}

/// `session` running the first broker login of `first`; the provider's tokens are kept among
/// its secret notes.
pub fn with_first_login(
    session: AuthenticationSession,
    first: &FirstLogin,
) -> BrokerResult<AuthenticationSession> {
    let session = with_record(session, note::FIRST_LOGIN, first)?;
    Ok(match &first.identity.tokens {
        Some(tokens) => session.with_secret_note(note::FIRST_LOGIN_TOKENS, tokens.stored()?),
        None => session.without_secret_note(note::FIRST_LOGIN_TOKENS),
    })
}

/// The first broker login `session` runs, with the provider's tokens.
pub fn first_login(session: &AuthenticationSession) -> Option<FirstLogin> {
    let first: FirstLogin = record(session, note::FIRST_LOGIN)?;
    let tokens = session
        .secret_notes
        .get(note::FIRST_LOGIN_TOKENS)
        .and_then(|stored| ProviderTokens::from_stored(stored).ok());
    Some(FirstLogin {
        identity: BrokeredIdentity {
            tokens,
            ..first.identity
        },
        ..first
    })
}

pub fn without_first_login(session: AuthenticationSession) -> AuthenticationSession {
    without(session, note::FIRST_LOGIN).without_secret_note(note::FIRST_LOGIN_TOKENS)
}

/// `registry` with the steps of first broker login flows.
#[expect(clippy::missing_panics_doc, reason = "built-in provider ids are valid")]
pub fn with_first_login_steps(registry: Registry) -> Registry {
    let steps: [(&str, Provider); 5] = [
        (
            authenticator::IDP_REVIEW_PROFILE,
            Provider::Authenticator(Arc::new(ReviewProfile)),
        ),
        (
            authenticator::IDP_CREATE_USER_IF_UNIQUE,
            Provider::Authenticator(Arc::new(CreateUserIfUnique)),
        ),
        (
            authenticator::IDP_AUTO_LINK,
            Provider::Authenticator(Arc::new(AutoLink)),
        ),
        (
            authenticator::IDP_CONFIRM_LINK,
            Provider::Authenticator(Arc::new(ConfirmLink)),
        ),
        (
            authenticator::IDP_EMAIL_VERIFICATION,
            Provider::Authenticator(Arc::new(EmailVerification)),
        ),
    ];
    steps
        .into_iter()
        .fold(registry, |registry, (id, provider)| {
            registry.with(
                ProviderId::parse(id).expect("built-in provider ids are valid"),
                provider,
            )
        })
}

/// The first broker login of the step's session.
fn running(ctx: &StepContext<'_>) -> Option<FirstLogin> {
    first_login(ctx.session)
}

/// Steps outside a first broker login fail the flow.
fn outside() -> Outcome {
    Outcome::Failure(Failure::NotAuthenticated)
}

/// The note keeping `first` for later steps.
fn noted(first: &FirstLogin) -> AuthResult<StringMap> {
    serde_json::to_string(first)
        .map(|json| StringMap::from([(note::FIRST_LOGIN.to_owned(), json)]))
        .map_err(|err| AuthError::new(AuthErrorKind::Internal, err))
}

#[cfg(test)]
mod tests {
    use kc_core::RealmBlueprint;
    use kc_model::vocabulary::flow;
    use kc_model::{Realm, RealmId, TenantContext, TenantId};

    use super::*;

    #[test]
    fn the_built_in_first_broker_login_flow_passes() {
        let realm = Realm::new(
            RealmId::generate(),
            TenantContext::new(TenantId::generate()),
            "shop".parse().unwrap(),
        );
        let registry = with_first_login_steps(kc_authn::builtin::built_in());
        let blueprint = RealmBlueprint::new(realm);
        let first_broker_login = blueprint
            .flows
            .iter()
            .find(|found| found.alias.as_str() == flow::FIRST_BROKER_LOGIN)
            .unwrap();
        assert_eq!(registry.check(&first_broker_login.steps), []);
        assert_eq!(
            blueprint.realm.flows.first_broker_login,
            Some(first_broker_login.id)
        );
    }
}
