use kc_core::{client_session_expiry, user_session_expiry};
use kc_model::{ClientSession, SessionKind, UserOrigin, UserSession, UserSessionId};

use super::PreviewRequest;
use crate::claims::organizations;
use crate::error::{OAuthResult, Reason};
use crate::organization::{OrganizationScope, OrganizationSelection, Resolution};
use crate::scope::GrantedScopes;

/// How the previewed tokens would come about, stored nowhere.
pub(super) enum Login {
    /// The user signs in to the client.
    Session {
        session: Box<UserSession>,
        client_session: Box<ClientSession>,
        organizations: OrganizationSelection,
    },
    /// The client asks for itself.
    ServiceAccount,
}

impl Login {
    pub(super) async fn of(
        request: &PreviewRequest<'_>,
        scopes: &GrantedScopes,
    ) -> OAuthResult<Self> {
        if request.user.origin == UserOrigin::ServiceAccount(request.client.id) {
            return Ok(Self::ServiceAccount);
        }
        let settings = &request.realm.sessions;
        let now = request.now;
        let session = UserSession::new(
            UserSessionId::generate(),
            request.realm.context(),
            request.user.id,
            SessionKind::Online,
            now,
            user_session_expiry(settings, SessionKind::Online, false, now, now),
        );
        let client_session = ClientSession {
            scopes: scopes.ids(),
            ..ClientSession::new(
                &session,
                request.client.id,
                now,
                client_session_expiry(settings, &session, now, now),
            )
        };
        Ok(Self::Session {
            organizations: chosen(request, scopes).await?,
            session: Box::new(session),
            client_session: Box::new(client_session),
        })
    }

    pub(super) fn session(&self) -> Option<&UserSession> {
        match self {
            Self::Session { session, .. } => Some(session),
            Self::ServiceAccount => None,
        }
    }

    pub(super) fn client_session(&self) -> Option<&ClientSession> {
        match self {
            Self::Session { client_session, .. } => Some(client_session),
            Self::ServiceAccount => None,
        }
    }

    pub(super) fn organizations(&self) -> &OrganizationSelection {
        match self {
            Self::Session { organizations, .. } => organizations,
            Self::ServiceAccount => &OrganizationSelection::Unrestricted,
        }
    }
}

/// The organizations the login would choose; all of the user's where it would ask.
async fn chosen(
    request: &PreviewRequest<'_>,
    scopes: &GrantedScopes,
) -> OAuthResult<OrganizationSelection> {
    if !request.realm.organizations_enabled {
        return Ok(OrganizationSelection::Chosen([].into()));
    }
    let Some(scope) = OrganizationScope::of(scopes, request.scope) else {
        return Ok(OrganizationSelection::Unrestricted);
    };
    let memberships = organizations(
        request.tx,
        request.realm.context(),
        request.user,
        &OrganizationSelection::Unrestricted,
    )
    .await?;
    match scope.resolve(memberships) {
        Resolution::Chosen(organizations) | Resolution::Choose(organizations) => {
            Ok(OrganizationSelection::Chosen(
                organizations
                    .into_iter()
                    .map(|organization| organization.id)
                    .collect(),
            ))
        }
        Resolution::Refused(_) => Err(Reason::AccessDenied.into()),
    }
}
