use axum::Json;
use kc_model::{
    AdminResource, Client, EntityKind, Invalid, RealmContext, Refused, Timestamp, UserSessionId,
};
use kc_oidc::Issuer;
use kc_oidc::impersonation::{ImpersonationToken, Impersonator};
use kc_storage::Store;
use url::Url;

use super::{UserPath, find};
use crate::auth::{ActorSession, AdminActor};
use crate::error::AdminError;
use crate::escalation::may_impersonate;
use crate::extract::{Body, Ids};
use crate::representation::{ImpersonationLinkRepresentation, ImpersonationLinkRequest};
use crate::request::{AdminRequest, Change, Impersonate};
use crate::violation::Refusal;
use crate::vocabulary::{field, segment};

/// A link that opens the client signed in as the user. The actor acts as one user at a time:
/// asking for a link ends the impersonation before it, opened or not.
pub(super) async fn impersonate(
    request: AdminRequest<Impersonate>,
    Ids(path): Ids<UserPath>,
    Body(body): Body<ImpersonationLinkRequest>,
) -> Result<Json<ImpersonationLinkRepresentation>, AdminError> {
    let user = find(&request, path.user).await?;
    let actor_session = own_session(&request.actor)?.clone();
    if !user.enabled || user.is_service_account() {
        return Err(AdminError::forbidden(&Refusal::NotImpersonable));
    }
    may_impersonate(
        request.tx.as_ref(),
        request.context(),
        &request.actor,
        user.id,
        request.now,
    )
    .await?;
    let client = request
        .tx
        .clients()
        .get(request.context(), body.client)
        .await?
        .filter(|client| client.enabled)
        .ok_or_else(unknown_client)?;
    if !client.allows_impersonation() {
        return Err(AdminError::forbidden(&Refusal::ImpersonationDisabled));
    }
    let back = landing(&client, body.redirect_uri)?;
    let keys = request
        .state
        .keys()
        .key_ring(request.tx.as_ref(), request.context())
        .await?;
    let url = request.issuer();
    let issuer = Issuer {
        url: &url,
        keys: &keys,
        now: request.now,
    };
    let acting = UserSessionId::generate();
    let token = ImpersonationToken::new(
        &issuer,
        (user.id, acting),
        (client.client_id.clone(), back),
        Impersonator {
            sub: request.actor.user_id,
            username: actor_session.username.clone(),
            sid: actor_session.id,
            home: actor_session.home.clone(),
        },
        actor_session.expires_at,
    )?;
    let link = ImpersonationLinkRepresentation {
        url: token.url(&issuer)?,
        expires_at: token.expires_at().ok_or_else(AdminError::internal)?,
    };
    let id = user.id.to_string();
    let change = Change::action(
        AdminResource::User,
        &[segment::USERS, &id, segment::IMPERSONATION],
    )
    .with_representation(&ImpersonationLinkRequest {
        client: client.id,
        redirect_uri: Some(token.back.clone()),
    });
    let (state, realm, now) = (request.state.clone(), request.context(), request.now);
    request.commit([change]).await?;
    take_on(
        state.store(),
        &actor_session,
        Acting {
            realm,
            session: acting,
        },
        now,
    )
    .await?;
    Ok(Json(link))
}

/// The session of a user started by an impersonation.
struct Acting {
    realm: RealmContext,
    session: UserSessionId,
}

/// The session `actor` signed in to themselves.
fn own_session(actor: &AdminActor) -> Result<&ActorSession, AdminError> {
    actor
        .session
        .as_ref()
        .filter(|session| !session.impersonated)
        .ok_or_else(|| AdminError::forbidden(&Refusal::NoOwnSession))
}

fn unknown_client() -> AdminError {
    AdminError::validation(vec![Refused::new(
        field::CLIENT,
        Invalid::Unknown {
            kind: EntityKind::Client,
        },
    )])
}

/// Where the link leads: the `requested` redirect URI of `client`, else its home URL.
fn landing(client: &Client, requested: Option<Url>) -> Result<Url, AdminError> {
    let Some(uri) = requested else {
        return client
            .home_url
            .clone()
            .ok_or_else(|| AdminError::forbidden(&Refusal::NoHomeUrl));
    };
    let registered = client
        .oidc()
        .is_some_and(|oidc| oidc.redirect_uris.contains(&uri));
    if registered {
        Ok(uri)
    } else {
        Err(AdminError::validation(vec![Refused::new(
            field::REDIRECT_URI,
            Refusal::UnregisteredRedirect,
        )]))
    }
}

/// Names `acting` on the session `actor` acts from, which may be of another tenant, and ends
/// the session they acted in before.
async fn take_on(
    store: &dyn Store,
    actor: &ActorSession,
    acting: Acting,
    now: Timestamp,
) -> Result<(), AdminError> {
    let home = actor.home.context;
    let tx = store.begin(home.tenant()).await?;
    let session = tx
        .user_sessions()
        .get(home, actor.id, now)
        .await?
        .ok_or_else(AdminError::invalid_token)?;
    let previous = session.acting_in();
    tx.user_sessions()
        .update(session.with_impersonating_in(acting.realm, acting.session))
        .await?;
    tx.commit().await?;
    if let Some((realm, previous)) = previous {
        let tx = store.begin(realm.tenant()).await?;
        tx.user_sessions().delete(realm, previous).await?;
        tx.commit().await?;
    }
    Ok(())
}
