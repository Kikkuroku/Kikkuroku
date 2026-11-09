use std::collections::BTreeSet;

use axum::http::header::{ACCEPT_LANGUAGE, CONTENT_TYPE};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use kc_authn::{Page as FlowPage, Widget};
use kc_crypto::random_token;
use kc_media::MediaType;
use kc_model::{Locale, StringMap};
use kc_theme::{Audience, View};
use url::Url;

use crate::context::RealmRequest;
use crate::error::ApiError;
use crate::routes::cors::with_headers;
use crate::routes::csp;
use crate::routes::locale::negotiate_locale;
use crate::state::AppState;

use super::Site;
use super::render::framed_page_headers;

/// Random bytes in a page's CSP nonce.
const CSP_NONCE_BYTES: usize = 16;

/// The negotiated locale and the realm's texts for it.
pub(in crate::routes) struct Texts {
    pub(super) locale: Locale,
    pub(super) texts: StringMap,
}

/// The texts for the first of the `preferred` locales or else the `Accept-Language` languages
/// the realm supports.
pub(in crate::routes) async fn texts(
    state: &AppState,
    request: &RealmRequest,
    headers: &HeaderMap,
    preferred: &[Locale],
) -> Result<Texts, ApiError> {
    let locale = negotiate_locale(
        preferred,
        headers
            .get(ACCEPT_LANGUAGE)
            .and_then(|value| value.to_str().ok()),
        &request.realm,
        &state.oidc().theme.current().locales(),
    );
    let texts = request
        .tx
        .localizations()
        .get(request.realm.context(), &locale)
        .await?
        .map(|texts| texts.texts)
        .unwrap_or_default();
    Ok(Texts { locale, texts })
}

/// `view` as an HTML response with `status` and the page headers: only the page's own inline
/// scripts and styles, which carry the response's nonce, may run.
pub(in crate::routes) fn html(
    state: &AppState,
    site: &Site,
    texts: &Texts,
    status: StatusCode,
    view: View<'_>,
) -> Response {
    let resources = site.resources();
    let shown = site.shown();
    let realm = Audience::of_realm(&site.realm, &texts.locale, &texts.texts, &resources);
    let audience = Audience {
        theme: &shown,
        name: site
            .brand
            .as_ref()
            .map_or(realm.name, |brand| brand.name.as_str()),
        ..realm
    };
    let Ok(nonce) = random_token(CSP_NONCE_BYTES) else {
        tracing::error!("no randomness for the page's nonce");
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    match state
        .oidc()
        .theme
        .current()
        .render(view, audience, nonce.expose())
    {
        Ok(html) => with_headers(
            (status, [(CONTENT_TYPE, MediaType::Html.as_str())], html).into_response(),
            framed_page_headers(&site.realm, &frame_sources(view))
                .chain(csp::page_policy(nonce.expose(), scripts(view))),
        ),
        Err(err) => {
            tracing::error!(error = %err, "rendering failed");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

/// The origins the page of `view` frames: the clients' front-channel logout URLs, or those of
/// a human check's challenge.
fn frame_sources(view: View<'_>) -> BTreeSet<String> {
    match (view, widget(view)) {
        (View::FrontchannelLogout { urls, .. }, _) => urls
            .iter()
            .map(Url::origin)
            .filter(url::Origin::is_tuple)
            .map(|origin| origin.ascii_serialization())
            .collect(),
        (_, Some(widget)) => widget.frames.clone(),
        (_, None) => BTreeSet::new(),
    }
}

/// The scripts the page of `view` runs: a human check's widget loads its vendor's.
fn scripts(view: View<'_>) -> csp::Scripts {
    match widget(view) {
        Some(_) => csp::Scripts::Loaded,
        None => csp::Scripts::Own,
    }
}

/// The human check the page of `view` shows.
fn widget(view: View<'_>) -> Option<&Widget> {
    match view {
        View::Flow {
            page:
                FlowPage::Register {
                    human_check: Some(widget),
                    ..
                }
                | FlowPage::HumanCheck { widget, .. },
            ..
        } => Some(widget),
        _ => None,
    }
}
