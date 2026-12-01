use axum::http::StatusCode;
use kc_model::{AdminResource, User};
use kc_oidc::endpoint::EndpointContext;
use kc_oidc::logout::{
    BackchannelDelivery, BackchannelNotifier, BackchannelReport, SessionScope, log_out_client,
    log_out_session, log_out_user, notify_backchannel,
};
use kc_oidc::{Issuer, MapperRegistry};

use super::super::users::{self, UserPath};
use crate::error::AdminError;
use crate::extract::{Ids, Params};
use crate::request::{AdminRequest, Change, ManageUser, ManageUsers};
use crate::vocabulary::segment;

use super::{EndOptions, Ending, SessionPath, Target};

/// Ends the user's online sessions, or with `scope=all` every session and every token issued
/// to the user so far; clients using back-channel logout are told after the commit.
pub(super) async fn end_user_sessions(
    request: AdminRequest<ManageUser>,
    Ids(path): Ids<UserPath>,
    Params(options): Params<EndOptions>,
) -> Result<StatusCode, AdminError> {
    let user = users::find(&request, path.user).await?;
    let scope = match options.scope {
        Ending::Online => SessionScope::Online,
        Ending::All => SessionScope::All,
    };
    let deliveries = end(&request, Target::User(user.id, scope)).await?;
    if options.scope == Ending::All {
        let revoked = User {
            revoked_before: Some(request.now),
            ..user.clone()
        };
        request.tx.users().update(revoked).await?;
    }
    let id = user.id.to_string();
    let change = Change::delete(
        AdminResource::UserSession,
        &[segment::USERS, &id, segment::SESSIONS],
    );
    let notifier = request.state.backchannel();
    request.commit([change]).await?;
    notify(notifier.as_ref(), deliveries).await;
    Ok(StatusCode::NO_CONTENT)
}

/// Ends one session, online or offline, of a user the actor may manage.
pub(super) async fn end_session(
    request: AdminRequest<ManageUsers>,
    Ids(path): Ids<SessionPath>,
) -> Result<StatusCode, AdminError> {
    let session = request
        .tx
        .user_sessions()
        .get(request.context(), path.session, request.now)
        .await?
        .ok_or_else(AdminError::not_found)?;
    request.may_manage(session.user_id).await?;
    let deliveries = end(&request, Target::Session(path.session)).await?;
    let id = path.session.to_string();
    let change = Change::delete(AdminResource::UserSession, &[segment::SESSIONS, &id]);
    let notifier = request.state.backchannel();
    request.commit([change]).await?;
    notify(notifier.as_ref(), deliveries).await;
    Ok(StatusCode::NO_CONTENT)
}

/// Ends the sessions of `target` in the request's transaction; the logout tokens for the
/// clients to tell, signed by the realm.
pub(super) async fn end<P>(
    request: &AdminRequest<P>,
    target: Target<'_>,
) -> Result<Vec<BackchannelDelivery>, AdminError> {
    let keys = request
        .state
        .keys()
        .key_ring(request.tx.as_ref(), request.context())
        .await?;
    let url = request.issuer();
    let registry = MapperRegistry::default();
    let ctx = EndpointContext {
        tx: request.tx.as_ref(),
        realm: &request.realm,
        issuer: Issuer {
            url: &url,
            keys: &keys,
            now: request.now,
        },
        registry: &registry,
    };
    let logged_out = match target {
        Target::Session(session) => log_out_session(&ctx, session).await?,
        Target::User(user, scope) => log_out_user(&ctx, user, scope).await?,
        Target::Client(user, client, scope) => {
            log_out_client(&ctx, user, client, scope).await?.logged_out
        }
    };
    Ok(logged_out.backchannel_deliveries(&ctx.issuer, &request.realm)?)
}

/// Sends the logout tokens; a client that cannot be told is logged, not an error.
async fn notify(notifier: &dyn BackchannelNotifier, deliveries: Vec<BackchannelDelivery>) {
    notify_backchannel(notifier, deliveries)
        .await
        .iter()
        .for_each(BackchannelReport::log);
}
