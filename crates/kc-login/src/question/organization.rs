use async_trait::async_trait;
use futures::{StreamExt, TryStreamExt, stream};
use kc_authn::vocabulary::field;
use kc_authn::{Form, OrganizationChoice as Choice, Page};
use kc_model::{AuthenticationSession, Organization};
use kc_oidc::Reason;
use kc_oidc::organization::{OrganizationSelection, Resolution};
use kc_oidc::vocabulary::note as client_note;

use crate::error::LoginResult;
use crate::service::with_note;
use crate::vocabulary::note;

use super::delegation::requested;
use super::{Asked, Asking, Question, refusal, refused, silent};

/// Which organizations the token is about, when the client was granted the organization scope:
/// chosen from the scope's argument, the user's only organization, or by asking. Realms with
/// organizations off choose none.
pub(super) struct OrganizationChoice;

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
