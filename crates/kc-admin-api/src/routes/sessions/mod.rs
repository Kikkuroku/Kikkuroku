mod consents;
mod ending;
mod listing;

use kc_model::{Client, ClientId, Timestamp, UserId, UserSessionId};
use kc_oidc::logout::SessionScope;
use schemars::JsonSchema;
use serde::Deserialize;

use super::realm_route;
use super::users::user_route;
use crate::api::{Api, Doc, delete, get};
use crate::paging::{CursorPage, CursorParams};
use crate::representation::{
    SessionKindRepresentation, UserConsentRepresentation, UserSessionRepresentation,
};
use crate::vocabulary::{capture, segment, tag};

use self::consents::{consents, revoke_consent};
use self::ending::{end_session, end_user_sessions};
use self::listing::{list, realm_sessions};

#[derive(Debug, Deserialize, JsonSchema)]
pub(super) struct SessionPath {
    session: UserSessionId,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub(super) struct ConsentPath {
    client: ClientId,
}

/// Which of a user's sessions an admin ends.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub(super) enum Ending {
    /// Online sessions; offline sessions keep backing offline tokens.
    #[default]
    Online,
    /// Every session, and every token issued to the user so far.
    All,
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub(super) struct EndOptions {
    #[serde(default)]
    scope: Ending,
}

/// Unset filters match every live session of the realm.
#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub(super) struct SessionFilter {
    user: Option<UserId>,
    /// Sessions this client (by id) takes part in.
    client: Option<ClientId>,
    kind: Option<SessionKindRepresentation>,
}

/// Where a listing of sessions stopped, as its cursor holds it.
pub(super) type SessionCursor = (Timestamp, UserSessionId);

/// The sessions an admin ends.
pub(super) enum Target<'a> {
    Session(UserSessionId),
    User(UserId, SessionScope),
    /// A client's part of the user's sessions.
    Client(UserId, &'a Client, SessionScope),
}

pub(super) fn routes() -> Api {
    Api::new(tag::SESSIONS)
        .route(
            &user_route(&[segment::SESSIONS]),
            get(
                list,
                Doc::new("List the user's online and offline sessions")
                    .ok::<Vec<UserSessionRepresentation>>(),
            )
            .delete(
                end_user_sessions,
                Doc::new("End the user's sessions; with scope=all also every token issued so far")
                    .query::<EndOptions>()
                    .no_content(),
            ),
        )
        .route(
            &realm_route(&[segment::SESSIONS]),
            get(
                realm_sessions,
                Doc::new("List the realm's live sessions, oldest first")
                    .query::<SessionFilter>()
                    .query::<CursorParams>()
                    .ok::<CursorPage<UserSessionRepresentation>>(),
            ),
        )
        .route(
            &realm_route(&[segment::SESSIONS, capture::SESSION]),
            delete(end_session, Doc::new("End a session").no_content()),
        )
        .route(
            &user_route(&[segment::CONSENTS]),
            get(
                consents,
                Doc::new("List the user's consents").ok::<Vec<UserConsentRepresentation>>(),
            ),
        )
        .route(
            &user_route(&[segment::CONSENTS, capture::CLIENT]),
            delete(
                revoke_consent,
                Doc::new("Revoke a consent and with it the client's offline access").no_content(),
            ),
        )
}
