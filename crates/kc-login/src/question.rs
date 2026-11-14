//! What a login asks before it answers the client's authorization request.

use async_trait::async_trait;
use futures::future::BoxFuture;
use futures::{StreamExt, TryStreamExt, stream};
use kc_authn::vocabulary::field;
use kc_authn::{ActionEvent, Form, OrganizationChoice as Choice, Page};
use kc_core::Dispatch;
use kc_model::vocabulary::separator;
use kc_model::{AuthenticationSession, Client, EventKind, Organization, Prompt, User};
use kc_oidc::delegation::DelegateRequest;
use kc_oidc::organization::{OrganizationScope, OrganizationSelection, Resolution};
use kc_oidc::vocabulary::note as client_note;
use kc_oidc::{GrantedScopes, OAuthErrorKind, Reason, ScopeRequest};

use crate::consent;
use crate::error::LoginResult;
use crate::service::{Browser, Login, LoginService, refusal_of, with_note};
use crate::vocabulary::{event_detail, note};

/// The login a question is asked in.
#[derive(Clone, Copy)]
pub(crate) struct Asking<'a> {
    pub(crate) service: &'a LoginService,
    pub(crate) browser: Browser<'a>,
    pub(crate) client: &'a Client,
    pub(crate) user: &'a User,
}

/// How asking a question ended.
pub(crate) enum Asked {
    /// The login goes on with the session; `events` record what the answers did.
    Settled {
        session: Box<AuthenticationSession>,
        events: Vec<Dispatch>,
    },
    /// The login shows a page or ends.
    Ended(Box<Login>),
}

impl Asked {
    fn settled(session: AuthenticationSession) -> Self {
        Self::Settled {
            session: Box::new(session),
            events: Vec::new(),
        }
    }

    fn ended(login: Login) -> Self {
        Self::Ended(Box::new(login))
    }

    /// The same end, recording `recorded` too.
    fn with_events(self, recorded: Vec<Dispatch>) -> Self {
        match self {
            Self::Settled { session, events } => Self::Settled {
                session,
                events: recorded.into_iter().chain(events).collect(),
            },
            Self::Ended(login) => Self::Ended(Box::new(login.with_events(recorded))),
        }
    }
}

/// Something a login asks before it answers the client's authorization request.
#[async_trait]
pub(crate) trait Question: Send + Sync {
    /// The note set while the question's page is shown; the answer then belongs to it.
    fn phase(&self) -> &'static str;

    /// Settles the question for `session`: from `answer`, without asking, or by asking.
    async fn ask(
        &self,
        asking: Asking<'_>,
        session: AuthenticationSession,
        answer: Option<&Form>,
    ) -> LoginResult<Asked>;
}

/// The questions, in the order they are asked.
const QUESTIONS: [&dyn Question; 3] = [&OrganizationChoice, &DelegationChoice, &Consent];

/// Whether `session` shows the page of one of the questions.
pub(crate) fn answering(session: &AuthenticationSession) -> bool {
    QUESTIONS
        .iter()
        .any(|question| session.notes.contains_key(question.phase()))
}

/// Asks the questions in turn; `answer` goes to the one whose page the session shows.
pub(crate) async fn ask_all(
    asking: Asking<'_>,
    session: AuthenticationSession,
    answer: Option<&Form>,
) -> LoginResult<Asked> {
    ask_from(&QUESTIONS, asking, session, answer).await
}

fn ask_from<'a>(
    questions: &'a [&'a dyn Question],
    asking: Asking<'a>,
    session: AuthenticationSession,
    answer: Option<&'a Form>,
) -> BoxFuture<'a, LoginResult<Asked>> {
    Box::pin(async move {
        let Some((question, rest)) = questions.split_first() else {
            return Ok(Asked::settled(session));
        };
        let phase = question.phase();
        let answered = answer.filter(|_| session.notes.contains_key(phase));
        match question.ask(asking, session, answered).await? {
            Asked::Settled { session, events } => {
                let rest = ask_from(rest, asking, without_note(*session, phase), answer).await?;
                Ok(rest.with_events(events))
            }
            ended @ Asked::Ended(_) => Ok(ended),
        }
    })
}

fn without_note(session: AuthenticationSession, key: &str) -> AuthenticationSession {
    AuthenticationSession {
        notes: session
            .notes
            .into_iter()
            .filter(|(note, _)| note != key)
            .collect(),
        ..session
    }
}

/// The client's error response for `reason`.
fn refusal(
    browser: Browser<'_>,
    client: &Client,
    session: &AuthenticationSession,
    reason: Reason,
) -> Login {
    Login::shown(refusal_of(browser, client, &session.request, reason))
}

/// Ends the login with the client's error response for `reason`.
async fn refused(
    browser: Browser<'_>,
    client: &Client,
    session: &AuthenticationSession,
    reason: Reason,
) -> LoginResult<Asked> {
    browser
        .tx
        .authentication_sessions()
        .delete(browser.realm.context(), session.id)
        .await?;
    Ok(Asked::ended(refusal(browser, client, session, reason)))
}

fn silent(session: &AuthenticationSession) -> bool {
    session.request.prompt.contains(&Prompt::None)
}

/// Which organizations the token is about, when the client was granted the organization scope:
/// chosen from the scope's argument, the user's only organization, or by asking. Realms with
/// organizations off choose none.
struct OrganizationChoice;

#[async_trait]
impl Question for OrganizationChoice {
    fn phase(&self) -> &'static str {
        note::ORGANIZATION_PHASE
    }

    async fn ask(
        &self,
        asking: Asking<'_>,
        session: AuthenticationSession,
        answer: Option<&Form>,
    ) -> LoginResult<Asked> {
        if session.notes.contains_key(client_note::ORGANIZATIONS) {
            return Ok(Asked::settled(session));
        }
        if !asking.browser.realm.organizations_enabled {
            return Ok(Asked::settled(chose(session, [])));
        }
        let Some(scope) = requested(asking, &session).await? else {
            return Ok(Asked::settled(session));
        };
        match scope.resolve(memberships(asking).await?) {
            Resolution::Chosen(organizations) => Ok(Asked::settled(chose(session, &organizations))),
            Resolution::Refused(_) => {
                refused(
                    asking.browser,
                    asking.client,
                    &session,
                    Reason::AccessDenied,
                )
                .await
            }
            Resolution::Choose(organizations) => {
                let chosen = answer
                    .and_then(|form| form.get(field::ORGANIZATION))
                    .and_then(|alias| organizations.iter().find(|o| o.alias == alias));
                match chosen {
                    Some(organization) => Ok(Asked::settled(chose(session, [organization]))),
                    None if silent(&session) => Ok(Asked::ended(refusal(
                        asking.browser,
                        asking.client,
                        &session,
                        Reason::InteractionRequired,
                    ))),
                    None => show_choices(asking, session, &organizations).await,
                }
            }
        }
    }
}

/// What the session's request asks of the organization scope, if the client was granted it.
async fn requested(
    asking: Asking<'_>,
    session: &AuthenticationSession,
) -> LoginResult<Option<OrganizationScope>> {
    let (request, scopes) = granted(asking, session).await?;
    Ok(OrganizationScope::of(&scopes, &request))
}

/// The session's scope request and the scopes it grants the client.
async fn granted(
    asking: Asking<'_>,
    session: &AuthenticationSession,
) -> LoginResult<(ScopeRequest, GrantedScopes)> {
    let request = ScopeRequest::parse(session.request.scope());
    let realm_scopes = asking
        .browser
        .tx
        .client_scopes()
        .list(asking.browser.realm.context())
        .await?;
    let scopes = GrantedScopes::grant(asking.client, realm_scopes, &request)?;
    Ok((request, scopes))
}

/// Who may act for the user, when the client was granted a delegation scope: the delegate its
/// argument names, if the realm's admin permissions let them act for the user. A delegation
/// the request may not ask for ends the login with `invalid_scope`.
struct DelegationChoice;

#[async_trait]
impl Question for DelegationChoice {
    fn phase(&self) -> &'static str {
        note::DELEGATION_PHASE
    }

    async fn ask(
        &self,
        asking: Asking<'_>,
        session: AuthenticationSession,
        _: Option<&Form>,
    ) -> LoginResult<Asked> {
        if session.notes.contains_key(client_note::DELEGATE) {
            return Ok(Asked::settled(session));
        }
        let (request, scopes) = granted(asking, &session).await?;
        let delegate = match DelegateRequest::of(asking.client, &scopes, &request) {
            Ok(None) => return Ok(Asked::settled(session)),
            Ok(Some(named)) => {
                named
                    .resolve(
                        asking.browser.tx,
                        asking.client,
                        asking.user,
                        asking.browser.issuer.now,
                    )
                    .await
            }
            Err(err) => Err(err),
        };
        match delegate {
            Ok(delegate) => Ok(Asked::settled(AuthenticationSession {
                notes: session.notes.into_iter().chain(delegate.notes()).collect(),
                ..session
            })),
            Err(err) if err.kind() == OAuthErrorKind::InvalidScope => {
                refused(
                    asking.browser,
                    asking.client,
                    &session,
                    err.reason().clone(),
                )
                .await
            }
            Err(err) => Err(err.into()),
        }
    }
}

/// The user's enabled organizations, by name.
async fn memberships(asking: Asking<'_>) -> LoginResult<Vec<Organization>> {
    let tx = asking.browser.tx;
    let context = asking.browser.realm.context();
    let memberships = tx
        .organizations()
        .memberships_of(context, asking.user.id)
        .await?;
    let organizations: Vec<Organization> = stream::iter(memberships)
        .then(|member| async move {
            tx.organizations()
                .get(context, member.organization_id)
                .await
        })
        .try_filter_map(|organization| async move {
            Ok(organization.filter(|organization| organization.enabled))
        })
        .try_collect()
        .await?;
    Ok(sorted_by_name(organizations))
}

fn sorted_by_name(organizations: Vec<Organization>) -> Vec<Organization> {
    organizations
        .into_iter()
        .map(|organization| ((organization.name.clone(), organization.id), organization))
        .collect::<std::collections::BTreeMap<_, _>>()
        .into_values()
        .collect()
}

/// `session` with `organizations` chosen for its tokens.
fn chose<'a>(
    session: AuthenticationSession,
    organizations: impl IntoIterator<Item = &'a Organization>,
) -> AuthenticationSession {
    AuthenticationSession {
        notes: session
            .notes
            .into_iter()
            .chain([OrganizationSelection::note(organizations)])
            .collect(),
        ..session
    }
}

async fn show_choices(
    asking: Asking<'_>,
    session: AuthenticationSession,
    organizations: &[Organization],
) -> LoginResult<Asked> {
    let page = Page::SelectOrganization {
        organizations: organizations
            .iter()
            .map(|organization| Choice {
                alias: organization.alias.to_string(),
                name: organization.name.clone(),
            })
            .collect(),
    };
    let session = with_note(session, note::ORGANIZATION_PHASE);
    Ok(Asked::ended(
        asking
            .service
            .show(asking.browser, asking.client, session, page, Vec::new())
            .await?,
    ))
}

/// The user's consent to the scopes they have not granted the client yet. Approving a device is
/// always confirmed, so a link with a user code never approves on its own.
struct Consent;

#[async_trait]
impl Question for Consent {
    fn phase(&self) -> &'static str {
        note::CONSENT_PHASE
    }

    async fn ask(
        &self,
        asking: Asking<'_>,
        session: AuthenticationSession,
        answer: Option<&Form>,
    ) -> LoginResult<Asked> {
        let Asking {
            browser,
            client,
            user,
            ..
        } = asking;
        let missing = consent::missing(browser, client, &session, user).await?;
        let approves_device = session.notes.contains_key(note::DEVICE_USER_CODE);
        if missing.scopes.is_empty() && !approves_device {
            return Ok(Asked::settled(session));
        }
        match answer.map(consent::accepted) {
            Some(true) => {
                consent::grant(browser, client, user, &missing.scopes).await?;
                let granted = ActionEvent::new(EventKind::GrantConsent).with_detail(
                    event_detail::GRANTED_SCOPES,
                    missing
                        .scopes
                        .iter()
                        .map(|scope| scope.name.as_str())
                        .collect::<Vec<_>>()
                        .join(separator::SPACE_DELIMITED),
                );
                let events = asking
                    .service
                    .record_events(browser, client, Some(user.id), vec![granted])
                    .await?;
                Ok(Asked::settled(session).with_events(events))
            }
            Some(false) => refused(browser, client, &session, Reason::AccessDenied).await,
            None if silent(&session) => Ok(Asked::ended(refusal(
                browser,
                client,
                &session,
                Reason::ConsentRequired,
            ))),
            None => {
                let request = ScopeRequest::parse(session.request.scope());
                let resources = session
                    .request
                    .oidc()
                    .into_iter()
                    .flat_map(|oidc| &oidc.resources);
                let page = consent::page(client, &missing, &request, resources);
                let session = with_note(session, note::CONSENT_PHASE);
                Ok(Asked::ended(
                    asking
                        .service
                        .show(browser, client, session, page, Vec::new())
                        .await?,
                ))
            }
        }
    }
}
