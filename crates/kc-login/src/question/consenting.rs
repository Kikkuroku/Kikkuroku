use async_trait::async_trait;
use kc_authn::{ActionEvent, Form};
use kc_model::vocabulary::separator;
use kc_model::{AuthenticationSession, EventKind};
use kc_oidc::{Reason, ScopeRequest};

use crate::consent;
use crate::error::LoginResult;
use crate::service::with_note;
use crate::vocabulary::{event_detail, note};

use super::{Asked, Asking, Question, refusal, refused, silent};

/// The user's consent to the scopes they have not granted the client yet. Approving a device is
/// always confirmed, so a link with a user code never approves on its own.
pub(super) struct Consent;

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
