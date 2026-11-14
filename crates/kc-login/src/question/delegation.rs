use async_trait::async_trait;
use kc_authn::Form;
use kc_model::AuthenticationSession;
use kc_oidc::delegation::DelegateRequest;
use kc_oidc::organization::OrganizationScope;
use kc_oidc::vocabulary::note as client_note;
use kc_oidc::{GrantedScopes, OAuthErrorKind, ScopeRequest};

use crate::error::LoginResult;
use crate::vocabulary::note;

use super::{Asked, Asking, Question, refused};

/// Who may act for the user, when the client was granted a delegation scope: the delegate its
/// argument names, if the realm's admin permissions let them act for the user. A delegation
/// the request may not ask for ends the login with `invalid_scope`.
pub(super) struct DelegationChoice;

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

/// What the session's request asks of the organization scope, if the client was granted it.
pub(super) async fn requested(
    asking: Asking<'_>,
    session: &AuthenticationSession,
) -> LoginResult<Option<OrganizationScope>> {
    let (request, scopes) = granted(asking, session).await?;
    Ok(OrganizationScope::of(&scopes, &request))
}

/// The session's scope request and the scopes it grants the client.
pub(super) async fn granted(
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
