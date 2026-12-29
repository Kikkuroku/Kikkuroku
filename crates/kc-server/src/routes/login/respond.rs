use axum::http::HeaderMap;
use axum::response::Response;
use futures::future::try_join_all;
use kc_core::Dispatch;
use kc_login::{Login, Outcome};
use kc_model::{IdentityProvider, Locale, LoginVisibility, Timestamp};
use kc_storage::Page;

use crate::context::RealmRequest;
use crate::error::ApiError;
use crate::routes::brand;
use crate::routes::mail;
use crate::state::AppState;

use super::Site;
use super::page::texts;
use super::render::render;

/// Queues `login`'s e-mails, commits the request, renders `login`, then hands its events to
/// listeners and wakes the outbox job. When the request does not commit, what the login's
/// steps did outside its transaction is undone.
pub(in crate::routes) async fn respond(
    state: &AppState,
    request: RealmRequest,
    headers: &HeaderMap,
    site: &Site,
    login: Login,
) -> Result<Response, ApiError> {
    let response = responding(state, request, headers, site, login).await;
    if response.is_err() {
        site.abandon().await;
    }
    response
}

async fn responding(
    state: &AppState,
    request: RealmRequest,
    headers: &HeaderMap,
    site: &Site,
    login: Login,
) -> Result<Response, ApiError> {
    let preferred: Vec<Locale> = site
        .picked
        .iter()
        .chain(&login.locales)
        .cloned()
        .chain(site.cookies(headers).locale)
        .collect();
    let texts = texts(state, &request, headers, &preferred).await?;
    let emails = mail::compose(
        state.oidc().emails.as_ref(),
        request.tx.as_ref(),
        &request.realm,
        &login.mails,
        &texts.locale,
    )
    .await?;
    let queued = !emails.is_empty();
    mail::queue(
        request.tx.as_ref(),
        &request.realm,
        emails,
        Timestamp::now(),
    )
    .await?;
    let providers = offered_providers(state, &request, &login).await?;
    let brand = brand::of(&request, &login).await?;
    site.commit(request.tx).await?;
    crate::routes::logout::notify_clients(state, &site.issuer(), site.realm(), &login.logged_out);
    let branded = brand.map(|brand| site.clone().branded(Some(brand)));
    let site = branded.as_ref().unwrap_or(site);
    let response = render(state, site, &texts, &login, &providers);
    if queued {
        state.outbox().wake();
    }
    futures::future::join_all(login.events.into_iter().map(Dispatch::send)).await;
    Ok(response)
}

/// The identity providers a flow page `login` shows offers buttons for: enabled, for logging
/// in, and shown; none for other pages or while brokering is off. While the realm has
/// organizations on, those linked to organizations are offered only on pages of a login for
/// one of them.
pub(super) async fn offered_providers(
    state: &AppState,
    request: &RealmRequest,
    login: &Login,
) -> Result<Vec<IdentityProvider>, ApiError> {
    let page = matches!(login.outcome, Outcome::Page { .. });
    if !page || state.config().brokering.is_none() {
        return Ok(Vec::new());
    }
    let ctx = request.realm.context();
    let shown: Vec<IdentityProvider> = request
        .tx
        .identity_providers()
        .list(ctx, None, Page::ALL)
        .await?
        .into_iter()
        .filter(|provider| provider.allows_login() && provider.visibility == LoginVisibility::Shown)
        .collect();
    if !request.realm.organizations_enabled {
        return Ok(shown);
    }
    let organizations = request.tx.organizations();
    let linking = try_join_all(
        shown
            .iter()
            .map(|provider| organizations.linked_to(ctx, provider.id)),
    )
    .await?;
    Ok(shown
        .into_iter()
        .zip(linking)
        .filter(|(_, linking)| {
            linking.is_empty()
                || linking.iter().any(|organization| {
                    organization.enabled && Some(&organization.alias) == login.organization.as_ref()
                })
        })
        .map(|(provider, _)| provider)
        .collect())
}
