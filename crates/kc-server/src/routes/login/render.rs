use std::collections::BTreeSet;

use axum::http::header::{
    CACHE_CONTROL, CONTENT_SECURITY_POLICY, LOCATION, SET_COOKIE, STRICT_TRANSPORT_SECURITY,
};
use axum::http::{HeaderName, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use kc_login::{Login, Outcome};
use kc_model::{Email, IdentityProvider, Realm};
use kc_oidc::authorize::AuthorizationResponse;
use kc_theme::View;
use url::Url;

use crate::routes::cors::with_headers;
use crate::routes::csp;
use crate::state::AppState;

use super::flow_links::FlowLinks;
use super::page::{Texts, html};
use super::{Site, content};

/// A `303 See Other` to `url`: the browser follows it with a `GET`, also after a form post
/// carrying credentials (RFC 9700, 4.12).
pub(in crate::routes) fn redirect(url: &Url) -> Response {
    match HeaderValue::from_str(url.as_str()) {
        Ok(location) => (StatusCode::SEE_OTHER, [(LOCATION, location)]).into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

pub(super) fn render(
    state: &AppState,
    site: &Site,
    texts: &Texts,
    login: &Login,
    providers: &[IdentityProvider],
) -> Response {
    let page = |status: StatusCode, view: View<'_>| html(state, site, texts, status, view);
    let response = match &login.outcome {
        Outcome::Page {
            page: shown,
            session,
            step,
            token,
        } => {
            let action = site.action(*session, *step);
            let links = FlowLinks {
                locales: site.locale_choices(*session, &texts.locale),
                ..site.links(*session, providers)
            };
            let buttons = links.buttons();
            let locales = links.locale_links();
            page(
                StatusCode::OK,
                View::Flow {
                    page: shown,
                    action: &action,
                    token: token.as_str(),
                    links: links.view(&buttons, &locales, login),
                },
            )
        }
        Outcome::Respond(AuthorizationResponse::Redirect(url)) | Outcome::Redirect(url) => {
            with_headers(redirect(url), page_headers(&site.realm))
        }
        Outcome::Respond(AuthorizationResponse::FormPost { action, fields }) => {
            page(StatusCode::OK, View::FormPost { action, fields })
        }
        Outcome::Error(message) => page(StatusCode::BAD_REQUEST, View::Error { message: *message }),
        Outcome::DeviceApproved => page(StatusCode::OK, View::DeviceApproved),
        Outcome::Failed(failure) => page(
            StatusCode::BAD_REQUEST,
            View::Problem {
                key: failure.message_key(),
            },
        ),
        Outcome::Info { message, link } => page(
            StatusCode::OK,
            View::Info {
                message: *message,
                link: link.as_ref(),
            },
        ),
        Outcome::Confirm {
            key,
            username,
            address,
        } => {
            let action = site.action_token_endpoint();
            page(
                StatusCode::OK,
                View::ConfirmLink {
                    action: &action,
                    key,
                    username: username.as_str(),
                    address: address.as_ref().map(Email::as_str),
                },
            )
        }
    };
    let headers = site
        .set_cookies(&login.cookies)
        .into_iter()
        .map(|value| (SET_COOKIE, value));
    with_headers(response, headers)
}

/// Frames no other origin.
static NO_FRAMES: BTreeSet<String> = BTreeSet::new();

/// Headers of every page and redirect: no caching, and the realm's security headers.
pub(in crate::routes) fn page_headers(
    realm: &Realm,
) -> impl Iterator<Item = (HeaderName, HeaderValue)> + '_ {
    framed_page_headers(realm, &NO_FRAMES)
}

/// The page headers, with the realm's Content Security Policy letting the page frame
/// `frames`.
pub(super) fn framed_page_headers<'a>(
    realm: &'a Realm,
    frames: &'a BTreeSet<String>,
) -> impl Iterator<Item = (HeaderName, HeaderValue)> + 'a {
    let framing = move |(name, value): (HeaderName, HeaderValue)| {
        let allowing = (name == CONTENT_SECURITY_POLICY && !frames.is_empty())
            .then(|| value.to_str().ok())
            .flatten()
            .and_then(|policy| HeaderValue::from_str(&csp::allow_frames(policy, frames)).ok());
        (name, allowing.unwrap_or(value))
    };
    [(
        CACHE_CONTROL,
        const { HeaderValue::from_static(content::NO_STORE) },
    )]
    .into_iter()
    .chain(security_headers(realm).map(framing))
}

/// The realm's security headers but HSTS, which acts on the whole host: the server's
/// `http.strict_transport_security` sets it on every answer.
fn security_headers(realm: &Realm) -> impl Iterator<Item = (HeaderName, HeaderValue)> + '_ {
    realm
        .headers
        .iter()
        .filter_map(|(name, value)| {
            Some((
                HeaderName::from_bytes(name.as_bytes()).ok()?,
                HeaderValue::from_str(value).ok()?,
            ))
        })
        .filter(|(name, _)| *name != STRICT_TRANSPORT_SECURITY)
}
