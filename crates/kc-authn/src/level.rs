//! Levels of authentication: what a flow can reach, what a single sign-on session is good
//! for, and what a finished login reached.

use std::collections::BTreeMap;
use std::time::Duration;

use kc_model::{
    AuthenticationFlow, AuthenticationLevel, AuthenticationLevels, AuthenticationSession,
    AuthorizationRequest, CredentialKind, FlowStep, Prompt, RequestedLevel, SignIn, StepAction,
    TimeDelta, Timestamp, UserSession,
};

use crate::config::ConfigError;
use crate::provider::{Provider, Registry};
use crate::vocabulary::ACTION_MAX_AUTH_AGE;

/// A level of authentication guarded by a condition: its sub-flow authenticates the user at
/// `level`, which counts for later logins for `max_age`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LevelGuard {
    pub level: AuthenticationLevel,
    pub max_age: Duration,
}

impl LevelGuard {
    /// Whether the guarded sub-flow has to run. Until the login reached a first level (the
    /// single sign-on session counting as one) it runs; then only for levels up to the
    /// requested one that neither this login nor, within `max_age`, the session reached.
    pub fn needed(
        self,
        requested: Option<RequestedLevel>,
        previous: Option<&AuthenticationLevels>,
        current: &AuthenticationLevels,
        now: Timestamp,
    ) -> bool {
        if previous.is_none() && current.is_empty() {
            return true;
        }
        let wanted = requested.is_some_and(|requested| self.level <= requested.level());
        let held = current.contains(self.level)
            || previous.is_some_and(|levels| levels.holds(self.level, self.max_age, now));
        wanted && !held
    }
}

/// The levels a flow's conditions guard, with how long each counts for later logins.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FlowLevels(BTreeMap<AuthenticationLevel, Duration>);

impl FlowLevels {
    /// A level guarded more than once counts for the shortest of its max ages.
    pub fn of(flow: &AuthenticationFlow, registry: &Registry) -> Result<Self, ConfigError> {
        flow.walk()
            .filter_map(|step| match &step.action {
                StepAction::Authenticator { provider, config } => match registry.get(provider) {
                    Some(Provider::Condition(condition)) => {
                        condition.level(config.as_ref()).transpose()
                    }
                    _ => None,
                },
                StepAction::SubFlow(_) => None,
            })
            .try_fold(Self::default(), |levels, guard| {
                guard.map(|guard| levels.with(guard))
            })
    }

    #[must_use]
    pub fn with(self, guard: LevelGuard) -> Self {
        let max_age = self
            .0
            .get(&guard.level)
            .map_or(guard.max_age, |known| guard.max_age.min(*known));
        Self(self.0.into_iter().chain([(guard.level, max_age)]).collect())
    }

    pub fn levels(&self) -> impl Iterator<Item = AuthenticationLevel> + '_ {
        self.0.keys().copied()
    }

    /// The highest level a login through the flow can reach; a flow without guarded levels
    /// authenticates at [`AuthenticationLevel::AUTHENTICATED`].
    pub fn highest(&self) -> AuthenticationLevel {
        self.0
            .keys()
            .next_back()
            .copied()
            .unwrap_or(AuthenticationLevel::AUTHENTICATED)
    }

    /// The highest level such that it and every guarded level below it were reached in this
    /// login (`current`) or, within their max age, in `previous`; single sign-on when the
    /// lowest guarded level was not.
    pub fn reached(
        &self,
        previous: Option<&AuthenticationLevels>,
        current: &AuthenticationLevels,
        now: Timestamp,
    ) -> AuthenticationLevel {
        self.0
            .iter()
            .take_while(|&(level, max_age)| {
                current.contains(*level)
                    || previous.is_some_and(|levels| levels.holds(*level, *max_age, now))
            })
            .last()
            .map_or(AuthenticationLevel::SINGLE_SIGN_ON, |(level, _)| *level)
    }
}

/// The level of authentication a flow checks each kind of credential at: the highest guarded
/// level whose sub-flow has a step checking credentials of that kind.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CredentialLevels(BTreeMap<CredentialKind, AuthenticationLevel>);

impl CredentialLevels {
    pub fn of(flow: &AuthenticationFlow, registry: &Registry) -> Result<Self, ConfigError> {
        let checked = checked_kinds(&flow.steps, None, registry)?;
        Ok(Self(checked.into_iter().fold(
            BTreeMap::new(),
            |levels, (kind, level)| {
                let level = levels.get(&kind).map_or(level, |known| level.max(*known));
                levels.into_iter().chain([(kind, level)]).collect()
            },
        )))
    }

    /// The level credentials of `kind` are checked at; `None` when no guarded sub-flow checks
    /// them.
    pub fn level(&self, kind: CredentialKind) -> Option<AuthenticationLevel> {
        self.0.get(&kind).copied()
    }
}

/// The credential kinds `steps` check, each with its guard: the level of the last condition
/// before it among its siblings or, without one, `guard`.
fn checked_kinds(
    steps: &[FlowStep],
    guard: Option<AuthenticationLevel>,
    registry: &Registry,
) -> Result<Vec<(CredentialKind, AuthenticationLevel)>, ConfigError> {
    steps
        .iter()
        .try_fold((guard, Vec::new()), |(guard, found), step| {
            let (guard, more) = match &step.action {
                StepAction::Authenticator { provider, config } => match registry.get(provider) {
                    Some(Provider::Condition(condition)) => (
                        condition
                            .level(config.as_ref())?
                            .map(|condition| condition.level)
                            .or(guard),
                        Vec::new(),
                    ),
                    Some(Provider::Authenticator(authenticator)) => (
                        guard,
                        authenticator
                            .credential_kind()
                            .zip(guard)
                            .into_iter()
                            .collect(),
                    ),
                    _ => (guard, Vec::new()),
                },
                StepAction::SubFlow(sub_flow) => {
                    (guard, checked_kinds(&sub_flow.steps, guard, registry)?)
                }
            };
            Ok((guard, found.into_iter().chain(more).collect()))
        })
        .map(|(_, found)| found)
}

/// What a login proved, for required actions that weigh it, e.g. removing a credential.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Standing {
    /// The level the login reached.
    pub reached: AuthenticationLevel,
    /// The levels the client's browser flow checks credentials at.
    pub credentials: CredentialLevels,
}

impl Standing {
    /// Whether the login reached the level credentials of `kind` are checked at.
    pub fn covers(&self, kind: CredentialKind) -> bool {
        self.credentials
            .level(kind)
            .is_none_or(|needed| self.reached >= needed)
    }
}

impl Default for Standing {
    /// Authenticated through a flow that guards no levels.
    fn default() -> Self {
        Self {
            reached: AuthenticationLevel::AUTHENTICATED,
            credentials: CredentialLevels::default(),
        }
    }
}

/// What the browser's single sign-on session is good for in a login.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SsoDecision {
    /// Signs the user in as it is.
    Reuse,
    /// Identifies the user, who has to authenticate further: the session holds `held`, less
    /// than requested and less than the flow can reach.
    StepUp { held: AuthenticationLevel },
    /// The user has to authenticate again: `prompt=login`, or the last authentication is
    /// older than `max_age`.
    Reauthenticate,
}

impl SsoDecision {
    pub fn of(
        request: &AuthorizationRequest,
        requested: Option<RequestedLevel>,
        sso: &UserSession,
        levels: &FlowLevels,
        now: Timestamp,
    ) -> Self {
        if requires_reauthentication(request, sso, now) {
            return Self::Reauthenticate;
        }
        let held = levels.reached(
            Some(&sso.assurance.levels),
            &AuthenticationLevels::default(),
            now,
        );
        match requested.map(|requested| requested.level().min(levels.highest())) {
            Some(wanted) if wanted > held => Self::StepUp { held },
            _ => Self::Reuse,
        }
    }
}

/// `prompt=login`, `sso`'s last authentication is older than the request's `max_age`, or the
/// request's `id_token_hint` names another user than `sso`'s.
pub fn requires_reauthentication(
    request: &AuthorizationRequest,
    sso: &UserSession,
    now: Timestamp,
) -> bool {
    let older_than = |max_age: Duration| {
        TimeDelta::try_from(max_age)
            .is_ok_and(|max_age| now.signed_duration_since(sso.authenticated_at) > max_age)
    };
    request.prompt.contains(&Prompt::Login)
        || request
            .id_token_subject
            .is_some_and(|subject| subject != sso.user_id)
        || request.max_age.is_some_and(older_than)
        || (request.action.is_some() && older_than(ACTION_MAX_AUTH_AGE))
}

/// The levels of the browser's single sign-on session when they count for `session`: the
/// session belongs to the user being authenticated and the request does not ask to
/// authenticate again.
pub fn previous_levels<'a>(
    sso: Option<&'a UserSession>,
    session: &AuthenticationSession,
    now: Timestamp,
) -> Option<&'a AuthenticationLevels> {
    sso.filter(|sso| Some(sso.user_id) == session.user_id)
        .filter(|sso| !requires_reauthentication(&session.request, sso, now))
        .map(|sso| &sso.assurance.levels)
}

/// What a finished login achieved: the level it reached and how it used the single sign-on
/// session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Achievement {
    pub level: AuthenticationLevel,
    pub sign_in: SignIn,
}

impl Achievement {
    /// A login that authenticated the user reaches at least
    /// [`AuthenticationLevel::AUTHENTICATED`]; one that only used the single sign-on session
    /// reaches what the session holds.
    pub fn of(
        levels: &FlowLevels,
        sso: Option<&UserSession>,
        session: &AuthenticationSession,
        now: Timestamp,
    ) -> Self {
        let previous = previous_levels(sso, session, now);
        let reached = levels.reached(previous, &session.assurance.levels, now);
        let assurance = session.assurance.clone();
        let sign_in = match previous {
            Some(_) if assurance.is_empty() => SignIn::SingleSignOn,
            Some(_) => SignIn::StepUp(assurance),
            None => SignIn::Fresh(assurance),
        };
        let level = match sign_in {
            SignIn::SingleSignOn => reached,
            SignIn::StepUp(_) | SignIn::Fresh(_) => reached.max(AuthenticationLevel::AUTHENTICATED),
        };
        Self { level, sign_in }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use kc_model::{
        Assurance, AuthenticationMethod, AuthenticationSessionId, ClientId, RealmId, SecretHash,
        SessionKind, TenantContext, TenantId, Timestamp, UserId, UserSessionId,
    };
    use url::Url;

    use super::*;

    const ONE: AuthenticationLevel = AuthenticationLevel::new(1);
    const TWO: AuthenticationLevel = AuthenticationLevel::new(2);
    const HOUR: Duration = Duration::from_secs(3600);
    const MINUTE: Duration = Duration::from_secs(60);

    fn levels() -> FlowLevels {
        FlowLevels::default()
            .with(LevelGuard {
                level: ONE,
                max_age: HOUR,
            })
            .with(LevelGuard {
                level: TWO,
                max_age: MINUTE,
            })
    }

    fn ago(minutes: i64) -> Timestamp {
        Timestamp::now() - TimeDelta::minutes(minutes)
    }

    fn sso(user: UserId, reached: &[(AuthenticationLevel, i64)]) -> UserSession {
        let started = ago(120);
        let assurance = reached
            .iter()
            .fold(Assurance::default(), |assurance, (level, at)| {
                assurance.with_level(*level, ago(*at))
            });
        UserSession {
            assurance,
            authenticated_at: ago(10),
            ..UserSession::new(
                UserSessionId::generate(),
                TenantContext::new(TenantId::generate()).realm(RealmId::generate()),
                user,
                SessionKind::Online,
                started,
                started + TimeDelta::hours(8),
            )
        }
    }

    fn login(user: Option<UserId>, prompt: &[Prompt]) -> AuthenticationSession {
        let now = Timestamp::now();
        AuthenticationSession {
            user_id: user,
            request: AuthorizationRequest {
                prompt: prompt.iter().copied().collect::<BTreeSet<_>>(),
                ..AuthorizationRequest::openid_connect(
                    Url::parse("https://app.example/cb").unwrap(),
                )
            },
            ..AuthenticationSession::new(
                AuthenticationSessionId::generate(),
                TenantContext::new(TenantId::generate()).realm(RealmId::generate()),
                SecretHash::from_phc("$test$browser").unwrap(),
                ClientId::generate(),
                AuthorizationRequest::openid_connect(Url::parse("https://app.example/cb").unwrap()),
                now,
                now + TimeDelta::minutes(30),
            )
        }
    }

    #[test]
    fn levels_count_while_every_lower_level_holds() {
        let now = Timestamp::now();
        let previous = AuthenticationLevels::default()
            .with(ONE, ago(30))
            .with(TWO, ago(30));
        let none = AuthenticationLevels::default();
        assert_eq!(levels().reached(Some(&previous), &none, now), ONE);
        let current = none.clone().with(TWO, now);
        assert_eq!(levels().reached(Some(&previous), &current, now), TWO);
        let expired = AuthenticationLevels::default().with(ONE, ago(90));
        assert_eq!(
            levels().reached(Some(&expired), &none, now),
            AuthenticationLevel::SINGLE_SIGN_ON
        );
        assert_eq!(
            FlowLevels::default().reached(Some(&previous), &none, now),
            AuthenticationLevel::SINGLE_SIGN_ON
        );
    }

    #[test]
    fn hints_naming_another_user_require_authentication() {
        let user = UserId::generate();
        let session = sso(user, &[]);
        let hinted = |subject| AuthorizationRequest {
            id_token_subject: Some(subject),
            ..login(Some(user), &[]).request
        };
        let now = Timestamp::now();
        assert!(!requires_reauthentication(&hinted(user), &session, now));
        assert!(requires_reauthentication(
            &hinted(UserId::generate()),
            &session,
            now
        ));
    }

    #[test]
    fn sessions_below_the_requested_level_step_up() {
        let user = UserId::generate();
        let request = login(Some(user), &[]).request;
        let session = sso(user, &[(ONE, 30)]);
        let decide =
            |requested| SsoDecision::of(&request, requested, &session, &levels(), Timestamp::now());
        assert_eq!(decide(None), SsoDecision::Reuse);
        assert_eq!(
            decide(Some(RequestedLevel::Voluntary(ONE))),
            SsoDecision::Reuse
        );
        assert_eq!(
            decide(Some(RequestedLevel::Essential(TWO))),
            SsoDecision::StepUp { held: ONE }
        );
        let beyond_the_flow = Some(RequestedLevel::Voluntary(AuthenticationLevel::new(5)));
        assert_eq!(
            SsoDecision::of(
                &request,
                beyond_the_flow,
                &sso(user, &[(ONE, 30), (TWO, 0)]),
                &levels(),
                Timestamp::now()
            ),
            SsoDecision::Reuse
        );
    }

    #[test]
    fn flows_without_levels_step_up_to_authenticated() {
        let user = UserId::generate();
        let request = login(Some(user), &[]).request;
        let session = sso(user, &[]);
        let none = FlowLevels::default();
        assert_eq!(
            SsoDecision::of(
                &request,
                Some(RequestedLevel::Voluntary(ONE)),
                &session,
                &none,
                Timestamp::now()
            ),
            SsoDecision::StepUp {
                held: AuthenticationLevel::SINGLE_SIGN_ON
            }
        );
        assert_eq!(
            SsoDecision::of(&request, None, &session, &none, Timestamp::now()),
            SsoDecision::Reuse
        );
    }

    #[test]
    fn prompt_login_and_max_age_force_reauthentication() {
        let user = UserId::generate();
        let session = sso(user, &[(ONE, 5)]);
        let prompted = login(Some(user), &[Prompt::Login]).request;
        assert_eq!(
            SsoDecision::of(&prompted, None, &session, &levels(), Timestamp::now()),
            SsoDecision::Reauthenticate
        );
        let recent = AuthorizationRequest {
            max_age: Some(Duration::from_secs(300)),
            ..prompted.clone()
        };
        assert!(requires_reauthentication(
            &recent,
            &session,
            Timestamp::now()
        ));
        let lenient = AuthorizationRequest {
            prompt: BTreeSet::new(),
            max_age: Some(HOUR),
            ..prompted
        };
        assert!(!requires_reauthentication(
            &lenient,
            &session,
            Timestamp::now()
        ));
    }

    #[test]
    fn guarded_levels_run_until_reached_or_held() {
        let now = Timestamp::now();
        let two = LevelGuard {
            level: TWO,
            max_age: MINUTE,
        };
        let none = AuthenticationLevels::default();
        assert!(two.needed(None, None, &none, now));
        let current = none.clone().with(ONE, now);
        assert!(!two.needed(None, None, &current, now));
        assert!(two.needed(Some(RequestedLevel::Voluntary(TWO)), None, &current, now));
        let previous = none.clone().with(TWO, now);
        assert!(!two.needed(
            Some(RequestedLevel::Voluntary(TWO)),
            Some(&previous),
            &none,
            now
        ));
    }

    #[test]
    fn achievements_tell_reuse_step_up_and_fresh_logins_apart() {
        let user = UserId::generate();
        let session = sso(user, &[(ONE, 30)]);
        let now = Timestamp::now();
        let reused = Achievement::of(&levels(), Some(&session), &login(Some(user), &[]), now);
        assert_eq!(reused.level, ONE);
        assert_eq!(reused.sign_in, SignIn::SingleSignOn);

        let otp = Assurance::default()
            .with_level(TWO, now)
            .with_method(AuthenticationMethod::OneTimePassword);
        let stepped = AuthenticationSession {
            assurance: otp.clone(),
            ..login(Some(user), &[])
        };
        let stepped_up = Achievement::of(&levels(), Some(&session), &stepped, now);
        assert_eq!(stepped_up.level, TWO);
        assert_eq!(stepped_up.sign_in, SignIn::StepUp(otp));

        let password = Assurance::default().with_method(AuthenticationMethod::Password);
        let fresh = AuthenticationSession {
            assurance: password.clone(),
            ..login(Some(user), &[Prompt::Login])
        };
        let fresh = Achievement::of(&FlowLevels::default(), Some(&session), &fresh, now);
        assert_eq!(fresh.level, AuthenticationLevel::AUTHENTICATED);
        assert_eq!(fresh.sign_in, SignIn::Fresh(password));

        let other = Achievement::of(&levels(), Some(&session), &login(None, &[]), now);
        assert_eq!(other.sign_in, SignIn::Fresh(Assurance::default()));
        assert_eq!(other.level, AuthenticationLevel::AUTHENTICATED);
    }
}
