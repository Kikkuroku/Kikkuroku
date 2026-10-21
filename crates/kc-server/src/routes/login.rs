use std::str::FromStr;
use std::sync::Arc;

use axum::extract::rejection::RawFormRejection;
use axum::extract::{RawForm, RawQuery, State};
use axum::http::header::{
    ACCEPT_LANGUAGE, CACHE_CONTROL, CONTENT_TYPE, COOKIE, LOCATION, ORIGIN, SET_COOKIE,
};
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use chrono::Utc;
use cookie::{Cookie, CookieBuilder, SameSite};
use kc_authn::{Form, Message};
use kc_core::Dispatch;
use kc_crypto::KeyRing;
use kc_login::{Browser, Cookies, Identity, Login, Outcome};
use kc_model::{AuthenticationSessionId, Locale, Realm, Secret, StringMap, Timestamp};
use kc_oidc::authorize::AuthorizationResponse;
use kc_oidc::vocabulary::param;
use kc_oidc::{Issuer, Params};
use kc_storage::TenantTransaction;
use kc_theme::{Audience, View};
use url::Url;
use url::form_urlencoded;

use super::cors::with_headers;
use super::csp;
use crate::context::RealmRequest;
use crate::error::ApiError;
use crate::paths::{DEVICE, LOGIN_ACTIONS, login_actions, separator};
use crate::state::AppState;

mod cookie_name {
    /// The secret binding authentication sessions to the browser.
    pub(super) const BINDING: &str = "KC_BINDING";
    /// The signed single sign-on identity.
    pub(super) const IDENTITY: &str = "KC_IDENTITY";
    /// The signed authorization request a login restarts from.
    pub(super) const RESTART: &str = "KC_RESTART";
}

mod content {
    pub(super) const HTML: &str = "text/html; charset=utf-8";
    pub(super) const NO_STORE: &str = "no-store";
}

/// `Accept-Language` syntax.
mod accept_language {
    pub(super) const ENTRY: char = ',';
    pub(super) const PARAMETERS: char = ';';
    pub(super) const SUBTAG: char = '-';
}

const HTTPS: &str = "https";
const DEFAULT_LOCALE: &str = "en";

/// The browser's cookies relevant to logins.
pub(super) struct BrowserCookies {
    binding: Option<Secret>,
    identity: Option<String>,
    restart: Option<String>,
}

impl BrowserCookies {
    pub(super) fn of(headers: &HeaderMap) -> Self {
        let cookies: Vec<Cookie<'_>> = headers
            .get_all(COOKIE)
            .iter()
            .filter_map(|value| value.to_str().ok())
            .flat_map(Cookie::split_parse)
            .filter_map(Result::ok)
            .collect();
        let value = |name: &str| {
            cookies
                .iter()
                .find(|cookie| cookie.name() == name)
                .map(|cookie| cookie.value().to_owned())
        };
        Self {
            binding: value(cookie_name::BINDING).map(Secret::new),
            identity: value(cookie_name::IDENTITY),
            restart: value(cookie_name::RESTART),
        }
    }
}

/// What rendering and cookies need about the realm.
pub(super) struct Site {
    issuer: String,
    keys: Arc<KeyRing>,
    now: Timestamp,
    realm: Realm,
}

impl Site {
    pub(super) async fn load(state: &AppState, request: &RealmRequest) -> Result<Self, ApiError> {
        let keys = state
            .oidc()
            .keys
            .key_ring(request.tx.as_ref(), request.realm.context())
            .await?;
        Ok(Self {
            issuer: state.issuer(&request.tenant, &request.realm),
            keys,
            now: Utc::now(),
            realm: request.realm.clone(),
        })
    }

    pub(super) fn browser<'a>(
        &'a self,
        tx: &'a dyn TenantTransaction,
        cookies: &'a BrowserCookies,
    ) -> Browser<'a> {
        Browser {
            tx,
            realm: &self.realm,
            issuer: self.issuer(),
            ip_address: None,
            binding: cookies.binding.as_ref(),
            identity: cookies.identity.as_deref(),
            restart: cookies.restart.as_deref(),
        }
    }

    pub(super) fn issuer(&self) -> Issuer<'_> {
        Issuer {
            url: &self.issuer,
            keys: &self.keys,
            now: self.now,
        }
    }

    pub(super) fn realm(&self) -> &Realm {
        &self.realm
    }

    fn url(&self) -> Option<Url> {
        Url::parse(&self.issuer).ok()
    }

    /// The request comes from the realm's own pages, or does not say where from.
    pub(super) fn same_origin(&self, headers: &HeaderMap) -> bool {
        headers
            .get(ORIGIN)
            .and_then(|origin| origin.to_str().ok())
            .is_none_or(|origin| {
                self.url()
                    .is_some_and(|url| url.origin().ascii_serialization() == origin)
            })
    }

    /// Where the logout confirmation form posts to.
    pub(super) fn logout_action(&self) -> String {
        [self.issuer.as_str(), LOGIN_ACTIONS, login_actions::LOGOUT].concat()
    }

    /// Where the forms of `session`'s pages post to.
    fn action(&self, session: AuthenticationSessionId) -> String {
        let query = form_urlencoded::Serializer::new(String::new())
            .append_pair(login_actions::SESSION, &session.to_string())
            .finish();
        [
            self.issuer.as_str(),
            LOGIN_ACTIONS,
            login_actions::AUTHENTICATE,
            QUERY_START,
            &query,
        ]
        .concat()
    }

    /// Cookies are scoped to the realm's path.
    fn cookie_path(&self) -> String {
        self.url().map_or_else(
            || separator::PATH.to_owned(),
            |url| [url.path(), separator::PATH].concat(),
        )
    }

    fn secure(&self) -> bool {
        self.url().is_some_and(|url| url.scheme() == HTTPS)
    }

    fn cookie(&self, name: &'static str, value: String) -> CookieBuilder<'static> {
        Cookie::build((name, value))
            .path(self.cookie_path())
            .http_only(true)
            .secure(self.secure())
            .same_site(SameSite::Lax)
    }

    /// Removes the browser's identity cookie.
    pub(super) fn cleared_identity(&self) -> Option<HeaderValue> {
        HeaderValue::from_str(
            &self
                .cookie(cookie_name::IDENTITY, String::new())
                .max_age(cookie::time::Duration::ZERO)
                .build()
                .to_string(),
        )
        .ok()
    }

    fn set_cookies(&self, cookies: &Cookies) -> Vec<HeaderValue> {
        let base = |name: &'static str, value: String| self.cookie(name, value);
        let binding = cookies
            .binding
            .as_ref()
            .map(|secret| base(cookie_name::BINDING, secret.expose().to_owned()).build());
        let expiring = |name: &'static str, identity: &Identity| {
            let max_age = (identity.expires_at - self.now).num_seconds().max(0);
            let cookie = base(name, identity.value.clone());
            if identity.persistent {
                cookie
                    .max_age(cookie::time::Duration::seconds(max_age))
                    .build()
            } else {
                cookie.build()
            }
        };
        let identity = cookies
            .identity
            .as_ref()
            .map(|identity| expiring(cookie_name::IDENTITY, identity));
        let restart = cookies
            .restart
            .as_ref()
            .map(|restart| expiring(cookie_name::RESTART, restart));
        [binding, identity, restart]
            .into_iter()
            .flatten()
            .filter_map(|cookie| HeaderValue::from_str(&cookie.to_string()).ok())
            .collect()
    }
}

const QUERY_START: &str = "?";

pub(crate) async fn authorize_get(
    State(state): State<AppState>,
    request: RealmRequest,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
) -> Result<Response, ApiError> {
    let pairs = form_urlencoded::parse(query.unwrap_or_default().as_bytes())
        .into_owned()
        .collect();
    Box::pin(authorize(state, request, headers, pairs)).await
}

pub(crate) async fn authorize_post(
    State(state): State<AppState>,
    request: RealmRequest,
    headers: HeaderMap,
    body: Result<RawForm, RawFormRejection>,
) -> Result<Response, ApiError> {
    let pairs = body
        .map(|RawForm(bytes)| form_urlencoded::parse(&bytes).into_owned().collect())
        .unwrap_or_default();
    Box::pin(authorize(state, request, headers, pairs)).await
}

async fn authorize(
    state: AppState,
    request: RealmRequest,
    headers: HeaderMap,
    pairs: Vec<(String, String)>,
) -> Result<Response, ApiError> {
    let site = Site::load(&state, &request).await?;
    let cookies = BrowserCookies::of(&headers);
    let login = match Params::parse(pairs) {
        Ok(params) => {
            state
                .oidc()
                .login
                .authorize(site.browser(request.tx.as_ref(), &cookies), &params)
                .await?
        }
        Err(_) => error_login(Message::InvalidRequest),
    };
    let texts = texts(&state, &request, &headers, &[]).await?;
    request.tx.commit().await?;
    let response = render(&state, &site, &texts, &login);
    futures::future::join_all(login.events.into_iter().map(Dispatch::send)).await;
    Ok(response)
}

/// The device verification page: asks for the user code, then signs the user in to approve
/// the device.
pub(crate) async fn device(
    State(state): State<AppState>,
    request: RealmRequest,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
) -> Result<Response, ApiError> {
    let site = Site::load(&state, &request).await?;
    let user_code = form_urlencoded::parse(query.unwrap_or_default().as_bytes())
        .find(|(name, _)| name == param::USER_CODE)
        .map(|(_, value)| value.into_owned());
    let texts = texts(&state, &request, &headers, &[]).await?;
    let Some(user_code) = user_code else {
        request.tx.rollback().await?;
        let action = [site.issuer.as_str(), DEVICE].concat();
        let theme = state.oidc().theme.as_ref();
        let audience = Audience {
            realm: &site.realm,
            locale: &texts.locale,
            texts: &texts.texts,
        };
        return Ok(
            match theme.render(
                View::DeviceEntry {
                    action: &action,
                    message: None,
                },
                audience,
            ) {
                Ok(html) => (StatusCode::OK, [(CONTENT_TYPE, content::HTML)], html).into_response(),
                Err(err) => {
                    tracing::error!(error = %err, "rendering failed");
                    StatusCode::INTERNAL_SERVER_ERROR.into_response()
                }
            },
        );
    };
    let cookies = BrowserCookies::of(&headers);
    let login = Box::pin(
        state
            .oidc()
            .login
            .verify_device(site.browser(request.tx.as_ref(), &cookies), &user_code),
    )
    .await?;
    request.tx.commit().await?;
    let response = render(&state, &site, &texts, &login);
    futures::future::join_all(login.events.into_iter().map(Dispatch::send)).await;
    Ok(response)
}

pub(crate) async fn authenticate(
    State(state): State<AppState>,
    request: RealmRequest,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
    body: Result<RawForm, RawFormRejection>,
) -> Result<Response, ApiError> {
    let site = Site::load(&state, &request).await?;
    let session = form_urlencoded::parse(query.unwrap_or_default().as_bytes())
        .find(|(name, _)| name == login_actions::SESSION)
        .and_then(|(_, value)| AuthenticationSessionId::from_str(&value).ok());
    let login = match (session, body, site.same_origin(&headers)) {
        (Some(session), Ok(RawForm(bytes)), true) => {
            let form = Form::new(form_urlencoded::parse(&bytes).into_owned());
            let cookies = BrowserCookies::of(&headers);
            state
                .oidc()
                .login
                .answer(site.browser(request.tx.as_ref(), &cookies), session, form)
                .await?
        }
        _ => error_login(Message::InvalidRequest),
    };
    let texts = texts(&state, &request, &headers, &[]).await?;
    request.tx.commit().await?;
    let response = render(&state, &site, &texts, &login);
    futures::future::join_all(login.events.into_iter().map(Dispatch::send)).await;
    Ok(response)
}

fn error_login(message: Message) -> Login {
    Login::error(message)
}

/// The negotiated locale and the realm's texts for it.
pub(super) struct Texts {
    locale: Locale,
    texts: StringMap,
}

/// The texts for the first of the `preferred` locales or else the `Accept-Language` languages
/// the realm supports.
pub(super) async fn texts(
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
        &state.oidc().theme.locales(),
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

/// The language of the first `preferred` locale, else of the first `Accept-Language` entry,
/// that the realm supports (or, without realm localization, the theme has texts for); else the
/// realm's default.
fn negotiate_locale(
    preferred: &[Locale],
    accept: Option<&str>,
    realm: &Realm,
    theme: &[&str],
) -> Locale {
    let supported = |locale: &Locale| match &realm.localization {
        Some(localization) => localization.supports(locale),
        None => theme.contains(&locale.as_str()),
    };
    let accepted = accept
        .into_iter()
        .flat_map(|value| value.split(accept_language::ENTRY))
        .filter_map(|entry| entry.split(accept_language::PARAMETERS).next());
    preferred
        .iter()
        .map(Locale::as_str)
        .chain(accepted)
        .filter_map(|tag| tag.trim().split(accept_language::SUBTAG).next())
        .filter_map(|language| Locale::parse(&language.to_ascii_lowercase()).ok())
        .find(supported)
        .or_else(|| {
            realm
                .localization
                .as_ref()
                .map(|localization| localization.default_locale.clone())
        })
        .unwrap_or_else(|| Locale::parse(DEFAULT_LOCALE).expect("the default locale is valid"))
}

/// `view` as an HTML response with `status`.
pub(super) fn html(
    state: &AppState,
    site: &Site,
    texts: &Texts,
    status: StatusCode,
    view: View<'_>,
) -> Response {
    let audience = Audience {
        realm: &site.realm,
        locale: &texts.locale,
        texts: &texts.texts,
    };
    match state.oidc().theme.render(view, audience) {
        Ok(html) => (status, [(CONTENT_TYPE, content::HTML)], html).into_response(),
        Err(err) => {
            tracing::error!(error = %err, "rendering failed");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

pub(super) fn redirect(url: &Url) -> Response {
    match HeaderValue::from_str(url.as_str()) {
        Ok(location) => (StatusCode::FOUND, [(LOCATION, location)]).into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

fn render(state: &AppState, site: &Site, texts: &Texts, login: &Login) -> Response {
    let page = |status: StatusCode, view: View<'_>| html(state, site, texts, status, view);
    let response = match &login.outcome {
        Outcome::Page {
            page: shown,
            session,
        } => {
            let action = site.action(*session);
            page(
                StatusCode::OK,
                View::Flow {
                    page: shown,
                    action: &action,
                    links: kc_theme::Links::default(),
                },
            )
        }
        Outcome::Respond(AuthorizationResponse::Redirect(url)) => redirect(url),
        Outcome::Respond(AuthorizationResponse::FormPost { action, fields }) => with_headers(
            page(StatusCode::OK, View::FormPost { action, fields }),
            csp::script_policy(kc_theme::FORM_POST_SCRIPT_HASH),
        ),
        Outcome::Error(message) => page(StatusCode::BAD_REQUEST, View::Error { message: *message }),
        Outcome::DeviceApproved => page(StatusCode::OK, View::DeviceApproved),
        Outcome::Failed(failure) => page(
            StatusCode::BAD_REQUEST,
            View::Problem {
                key: failure.message_key(),
            },
        ),
        Outcome::Info { message, .. } => page(StatusCode::OK, View::Error { message: *message }),
        Outcome::Confirm { .. } => page(
            StatusCode::BAD_REQUEST,
            View::Error {
                message: Message::InvalidRequest,
            },
        ),
    };
    let headers = site
        .set_cookies(&login.cookies)
        .into_iter()
        .map(|value| (SET_COOKIE, value))
        .chain(page_headers(&site.realm));
    with_headers(response, headers)
}

/// Headers of every page: no caching, and the realm's security headers.
pub(super) fn page_headers(realm: &Realm) -> impl Iterator<Item = (HeaderName, HeaderValue)> + '_ {
    [(CACHE_CONTROL, HeaderValue::from_static(content::NO_STORE))]
        .into_iter()
        .chain(security_headers(realm))
}

fn security_headers(realm: &Realm) -> impl Iterator<Item = (HeaderName, HeaderValue)> + '_ {
    realm.headers.iter().filter_map(|(name, value)| {
        Some((
            HeaderName::from_bytes(name.as_bytes()).ok()?,
            HeaderValue::from_str(value).ok()?,
        ))
    })
}
