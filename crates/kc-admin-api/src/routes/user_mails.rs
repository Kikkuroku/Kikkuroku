use std::collections::BTreeMap;

use axum::http::StatusCode;
use kc_model::validation::{Refusals, Refused};
use kc_model::{
    AdminResource, Alias, Client, ClientIdentifier, EntityKind, FieldPath, Invalid, Realm,
    RequiredAction, User,
};

use super::realm_route;
use super::users::{self, UserPath, user_route};
use crate::api::{Api, Doc, post};
use crate::error::AdminError;
use crate::extract::{Body, Ids};
use crate::representation::{EmailTest, ExecuteActionsEmail, VerificationEmail};
use crate::request::{AdminRequest, Change, ManageRealm, ManageUser};
use crate::user_mail::{UserMail, UserMailDelivery, UserMailNotice};
use crate::violation::Refusal;
use crate::vocabulary::{field, segment, tag};

pub(super) fn routes() -> Api {
    Api::new(tag::USERS)
        .route(
            &user_route(&[segment::EXECUTE_ACTIONS_EMAILS]),
            post(
                execute_actions_email,
                Doc::new("E-mail the user a link to complete required actions")
                    .body::<ExecuteActionsEmail>()
                    .no_content(),
            ),
        )
        .route(
            &user_route(&[segment::VERIFICATION_EMAILS]),
            post(
                verification_email,
                Doc::new("E-mail the user a link to verify their address")
                    .body::<VerificationEmail>()
                    .no_content(),
            ),
        )
        .route(
            &realm_route(&[segment::EMAIL_TESTS]),
            post(
                email_test,
                Doc::new("Send a test e-mail through the realm's mail settings")
                    .body::<EmailTest>()
                    .no_content(),
            ),
        )
}

/// Sent once the request committed; the user needs an e-mail address.
async fn execute_actions_email(
    request: AdminRequest<ManageUser>,
    Ids(path): Ids<UserPath>,
    Body(body): Body<ExecuteActionsEmail>,
) -> Result<StatusCode, AdminError> {
    let user = users::find(&request, path.user).await?;
    let delivery = request.state.user_mails();
    sendable(&request.realm, &user, delivery.as_ref())?;
    let actions = enabled_actions(&request, &body.actions).await?;
    let client = client_named(&request, &body.client_id).await?;
    let registered = client
        .oidc()
        .is_some_and(|oidc| oidc.redirect_uris.contains(&body.redirect_uri));
    if !registered {
        return Err(AdminError::validation(vec![Refused::new(
            field::REDIRECT_URI,
            Refusal::UnregisteredRedirect,
        )]));
    }
    let change = sent(&user, segment::EXECUTE_ACTIONS_EMAILS);
    let notice = notice(
        &request,
        user,
        client,
        UserMail::ExecuteActions {
            actions,
            redirect: body.redirect_uri,
        },
    );
    delivery.queue(request.tx.as_ref(), notice).await?;
    request.commit([change]).await?;
    delivery.flush();
    Ok(StatusCode::NO_CONTENT)
}

/// Sent once the request committed; the user needs an e-mail address.
async fn verification_email(
    request: AdminRequest<ManageUser>,
    Ids(path): Ids<UserPath>,
    Body(body): Body<VerificationEmail>,
) -> Result<StatusCode, AdminError> {
    let user = users::find(&request, path.user).await?;
    let delivery = request.state.user_mails();
    sendable(&request.realm, &user, delivery.as_ref())?;
    let client = client_named(&request, &body.client_id).await?;
    let change = sent(&user, segment::VERIFICATION_EMAILS);
    let notice = notice(&request, user, client, UserMail::VerifyEmail);
    delivery.queue(request.tx.as_ref(), notice).await?;
    request.commit([change]).await?;
    delivery.flush();
    Ok(StatusCode::NO_CONTENT)
}

/// The action of sending `user` an e-mail, below the user's path at `mails`.
fn sent(user: &User, mails: &str) -> Change {
    let id = user.id.to_string();
    Change::action(AdminResource::User, &[segment::USERS, &id, mails])
}

/// Sends right away and reports what the mail server said.
async fn email_test(
    request: AdminRequest<ManageRealm>,
    Body(body): Body<EmailTest>,
) -> Result<StatusCode, AdminError> {
    let delivery = request.state.user_mails();
    if !delivery.reaches(&request.realm) {
        return Err(AdminError::conflict(&Refusal::Undeliverable));
    }
    let realm = request.realm.clone();
    request.close().await?;
    delivery
        .test(&realm, &body.to)
        .await
        .map(|()| StatusCode::NO_CONTENT)
        .map_err(|failure| AdminError::bad_gateway(failure.to_string()))
}

/// Fails unless e-mails of `realm` can be sent to `user`.
fn sendable(realm: &Realm, user: &User, delivery: &dyn UserMailDelivery) -> Result<(), AdminError> {
    if !delivery.reaches(realm) {
        return Err(AdminError::conflict(&Refusal::Undeliverable));
    }
    if user.email.is_none() {
        return Err(AdminError::conflict(&Refusal::NoEmail));
    }
    Ok(())
}

/// The realm's required actions named by `aliases`, in that order; each has to be enabled.
async fn enabled_actions<P>(
    request: &AdminRequest<P>,
    aliases: &[Alias],
) -> Result<Vec<RequiredAction>, AdminError> {
    let enabled: BTreeMap<Alias, RequiredAction> = request
        .tx
        .required_actions()
        .list(request.context())
        .await?
        .into_iter()
        .filter(|action| action.enabled)
        .map(|action| (action.alias.clone(), action))
        .collect();
    if aliases.is_empty() {
        return Err(AdminError::validation(vec![Refused::new(
            field::ACTIONS,
            Invalid::Required,
        )]));
    }
    let unknown: Refusals = aliases
        .iter()
        .enumerate()
        .filter(|(_, alias)| !enabled.contains_key(*alias))
        .map(|(index, _)| {
            Refused::new(
                FieldPath::root().at(field::ACTIONS).index(index),
                Invalid::Unknown {
                    kind: EntityKind::RequiredAction,
                },
            )
        })
        .collect();
    if !unknown.is_empty() {
        return Err(AdminError::validation(unknown));
    }
    Ok(aliases
        .iter()
        .filter_map(|alias| enabled.get(alias).cloned())
        .collect())
}

/// The enabled client with the OAuth `client_id` `id`, else a field error on `clientId`.
async fn client_named<P>(
    request: &AdminRequest<P>,
    id: &ClientIdentifier,
) -> Result<Client, AdminError> {
    request
        .tx
        .clients()
        .get_by_client_id(request.context(), id)
        .await?
        .filter(|client| client.enabled)
        .ok_or_else(|| {
            AdminError::validation(vec![Refused::new(
                field::CLIENT_ID,
                Invalid::Unknown {
                    kind: EntityKind::Client,
                },
            )])
        })
}

fn notice<P>(
    request: &AdminRequest<P>,
    user: User,
    client: Client,
    mail: UserMail,
) -> UserMailNotice {
    UserMailNotice {
        tenant: request.tenant.name.clone(),
        realm: request.realm.clone(),
        issuer: request.issuer(),
        user,
        client,
        mail,
    }
}
