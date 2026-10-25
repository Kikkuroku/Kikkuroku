use std::collections::BTreeMap;
use std::str::FromStr;
use std::sync::Arc;

use axum::extract::rejection::RawFormRejection;
use axum::extract::{Path, RawForm, RawQuery, State};
use axum::http::header::{
    ACCEPT_LANGUAGE, CACHE_CONTROL, CONTENT_TYPE, COOKIE, LOCATION, ORIGIN, SET_COOKIE,
};
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use chrono::Utc;
use cookie::{Cookie, CookieBuilder, SameSite};
use kc_authn::{Form, Message};
use kc_broker::endpoint_url;
use kc_broker::vocabulary::path as broker_path;
use kc_core::Dispatch;
use kc_crypto::KeyRing;
use kc_login::headless::HeadlessStep;
use kc_login::vocabulary::link;
use kc_login::{Browser, Cookies, Identity, Login, LoginFlow, Outcome};
use kc_model::{
    Alias, AuthenticationSessionId, IdentityProvider, Locale, LoginVisibility, Realm, Secret,
    StringMap, Timestamp,
};
use kc_oidc::authorize::AuthorizationResponse;
use kc_oidc::vocabulary::param;
use kc_oidc::{Issuer, Params};
use kc_storage::{Page, TenantTransaction};
use kc_theme::{Audience, Links, LocaleLink, ProviderLink, View};
use url::Url;
use url::form_urlencoded;

use super::cors::with_headers;
use super::{csp, mail};
use crate::context::RealmRequest;
use crate::error::ApiError;
use crate::paths::{
    DEVICE, LOGIN_ACTIONS, fetch_metadata, login_actions, param as path_param, separator,
};
use crate::state::AppState;

mod cookie_name {
    /// The secret binding authentication sessions to the browser.
    pub(super) const BINDING: &str = "KC_BINDING";
    /// The signed single sign-on identity.
    pub(super) const IDENTITY: &str = "KC_IDENTITY";
    /// The signed authorization request a login restarts from.
    pub(super) const RESTART: &str = "KC_RESTART";
    /// The locale the user picked on the realm's pages.
    pub(super) const LOCALE: &str = "KC_LOCALE";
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

/// The browser's cookies relevant to logins.
pub(super) struct BrowserCookies {
    binding: Option<Secret>,
    identity: Option<String>,
    restart: Option<String>,
    locale: Option<Locale>,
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
            locale: value(cookie_name::LOCALE).and_then(|tag| Locale::parse(&tag).ok()),
        }
    }
}

/// What rendering and cookies need about the realm.
pub(super) struct Site {
    issuer: String,
    keys: Arc<KeyRing>,
    now: Timestamp,
    realm: Realm,
    /// The locale the user picked on this request (`kc_locale`), one the realm supports.
    picked: Option<Locale>,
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
            picked: None,
        })
    }

    /// The site for a request that picks `tag` as its locale (`kc_locale`), when the realm
    /// supports it.
    pub(super) fn picking(self, tag: Option<&str>) -> Self {
        let picked = tag
            .and_then(|tag| Locale::parse(tag).ok())
            .filter(|locale| {
                self.realm
                    .localization
                    .as_ref()
                    .is_some_and(|localization| localization.supports(locale))
            });
        Self { picked, ..self }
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
            locale: self.picked.as_ref(),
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

    /// The request comes from the realm's own pages, or does not say where from. An opaque
    /// `Origin` (sent when the referrer policy hides it) is trusted only when the browser's fetch
    /// metadata says the request is same-origin.
    pub(super) fn same_origin(&self, headers: &HeaderMap) -> bool {
        let header = |name: &str| headers.get(name).and_then(|value| value.to_str().ok());
        match header(ORIGIN.as_str()) {
            None => true,
            Some(fetch_metadata::OPAQUE_ORIGIN) => {
                header(fetch_metadata::SITE) == Some(fetch_metadata::SAME_ORIGIN)
            }
            Some(origin) => self
                .url()
                .is_some_and(|url| url.origin().ascii_serialization() == origin),
        }
    }

    /// Where the logout confirmation form posts to.
    pub(super) fn logout_action(&self) -> String {
        [self.issuer.as_str(), LOGIN_ACTIONS, login_actions::LOGOUT].concat()
    }

    /// The login action at `path` for `session`.
    fn login_action(&self, path: &str, session: AuthenticationSessionId) -> String {
        let query = form_urlencoded::Serializer::new(String::new())
            .append_pair(login_actions::SESSION, &session.to_string())
            .finish();
        [
            self.issuer.as_str(),
            LOGIN_ACTIONS,
            path,
            QUERY_START,
            &query,
        ]
        .concat()
    }

    /// Where the forms of `session`'s pages post to; opening it shows the login form.
    fn action(&self, session: AuthenticationSessionId) -> String {
        self.login_action(login_actions::AUTHENTICATE, session)
    }

    /// The page of `session`, which runs `flow`, in each locale the realm offers; none unless
    /// it offers several.
    fn locale_choices(
        &self,
        session: AuthenticationSessionId,
        flow: Option<LoginFlow>,
        current: &Locale,
    ) -> Vec<LocaleChoice> {
        let path = match flow {
            Some(LoginFlow::Registration) => login_actions::REGISTRATION,
            Some(LoginFlow::ResetCredentials) => login_actions::RESET_CREDENTIALS,
            Some(LoginFlow::Browser) | None => login_actions::AUTHENTICATE,
        };
        self.realm
            .localization
            .iter()
            .filter(|localization| localization.supported_locales.len() > 1)
            .flat_map(|localization| &localization.supported_locales)
            .map(|locale| {
                let picking = form_urlencoded::Serializer::new(String::new())
                    .append_pair(param::LOCALE, locale.as_str())
                    .finish();
                LocaleChoice {
                    tag: locale.to_string(),
                    url: [
                        self.login_action(path, session).as_str(),
                        separator::QUERY_PAIRS,
                        &picking,
                    ]
                    .concat(),
                    current: locale == current,
                }
            })
            .collect()
    }

    /// The links of `session`'s pages: back to the login form, to the flows the realm offers,
    /// and to `providers`.
    fn links(&self, session: AuthenticationSessionId, providers: &[IdentityProvider]) -> FlowLinks {
        let offered = |flow: LoginFlow, path: &str| {
            flow.allowed(&self.realm)
                .then(|| self.login_action(path, session))
        };
        FlowLinks {
            login: self.action(session),
            registration: offered(LoginFlow::Registration, login_actions::REGISTRATION),
            reset_credentials: offered(
                LoginFlow::ResetCredentials,
                login_actions::RESET_CREDENTIALS,
            ),
            identity_providers: providers
                .iter()
                .map(|provider| ProviderButton {
                    name: provider
                        .display_name
                        .clone()
                        .unwrap_or_else(|| provider.alias.to_string()),
                    url: self.broker_login(&provider.alias, session),
                })
                .collect(),
            locales: Vec::new(),
        }
    }

    /// Where the login page's button for the provider `alias` leads for `session`.
    fn broker_login(&self, alias: &Alias, session: AuthenticationSessionId) -> String {
        let query = form_urlencoded::Serializer::new(String::new())
            .append_pair(login_actions::SESSION, &session.to_string())
            .finish();
        [
            self.issuer.as_str(),
            broker_path::BROKER,
            broker_path::SEPARATOR,
            alias.as_str(),
            broker_path::LOGIN,
            QUERY_START,
            &query,
        ]
        .concat()
    }

    /// Where action links lead.
    fn action_token_endpoint(&self) -> String {
        [self.issuer.as_str(), link::PATH].concat()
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

    /// Remembers the locale picked on this request for the browser's session.
    fn picked_locale_cookie(&self) -> Option<HeaderValue> {
        self.picked.as_ref().and_then(|locale| {
            HeaderValue::from_str(
                &self
                    .cookie(cookie_name::LOCALE, locale.to_string())
                    .build()
                    .to_string(),
            )
            .ok()
        })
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
    let picked = pairs
        .iter()
        .find(|(name, _)| name == param::LOCALE)
        .map(|(_, value)| value.as_str());
    let site = Site::load(&state, &request).await?.picking(picked);
    let cookies = BrowserCookies::of(&headers);
    let login = match Params::parse(pairs) {
        Ok(params) => {
            state
                .oidc()
                .login
                .authorize(site.browser(request.tx.as_ref(), &cookies), &params)
                .await?
        }
        Err(_) => Login::error(Message::InvalidRequest),
    };
    respond(&state, request, &headers, &site, login).await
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
    let providers = offered_providers(&state, &request, &login).await?;
    request.tx.commit().await?;
    let response = render(&state, &site, &texts, &login, &providers);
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
    let picked = query_value(query.as_deref(), param::LOCALE);
    let site = Site::load(&state, &request)
        .await?
        .picking(picked.as_deref());
    let login = match (
        session_of(query.as_deref()),
        body,
        site.same_origin(&headers),
    ) {
        (Some(session), Ok(RawForm(bytes)), true) => {
            let form = Form::new(form_urlencoded::parse(&bytes).into_owned());
            let cookies = BrowserCookies::of(&headers);
            state
                .oidc()
                .login
                .answer(site.browser(request.tx.as_ref(), &cookies), session, form)
                .await?
        }
        _ => Login::error(Message::InvalidRequest),
    };
    respond(&state, request, &headers, &site, login).await
}

/// Shows the login form of a session (back from registration or credential reset).
pub(crate) async fn login_form(
    State(state): State<AppState>,
    request: RealmRequest,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
) -> Result<Response, ApiError> {
    Box::pin(switch(state, request, headers, query, LoginFlow::Browser)).await
}

pub(crate) async fn registration(
    State(state): State<AppState>,
    request: RealmRequest,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
) -> Result<Response, ApiError> {
    Box::pin(switch(
        state,
        request,
        headers,
        query,
        LoginFlow::Registration,
    ))
    .await
}

pub(crate) async fn reset_credentials(
    State(state): State<AppState>,
    request: RealmRequest,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
) -> Result<Response, ApiError> {
    Box::pin(switch(
        state,
        request,
        headers,
        query,
        LoginFlow::ResetCredentials,
    ))
    .await
}

async fn switch(
    state: AppState,
    request: RealmRequest,
    headers: HeaderMap,
    query: Option<String>,
    flow: LoginFlow,
) -> Result<Response, ApiError> {
    let picked = query_value(query.as_deref(), param::LOCALE);
    let site = Site::load(&state, &request)
        .await?
        .picking(picked.as_deref());
    let login = match session_of(query.as_deref()) {
        Some(session) => {
            let cookies = BrowserCookies::of(&headers);
            state
                .oidc()
                .login
                .switch(site.browser(request.tx.as_ref(), &cookies), session, flow)
                .await?
        }
        None => Login::error(Message::InvalidRequest),
    };
    respond(&state, request, &headers, &site, login).await
}

/// Opens an e-mailed action link.
pub(crate) async fn action_token(
    State(state): State<AppState>,
    request: RealmRequest,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
) -> Result<Response, ApiError> {
    let key = form_urlencoded::parse(query.unwrap_or_default().as_bytes())
        .find(|(name, _)| name == link::KEY)
        .map(|(_, value)| value.into_owned());
    Box::pin(open_link(state, request, headers, key, false)).await
}

/// Opens an action link the user confirmed to open in this browser.
pub(crate) async fn action_token_confirmed(
    State(state): State<AppState>,
    request: RealmRequest,
    headers: HeaderMap,
    body: Result<RawForm, RawFormRejection>,
) -> Result<Response, ApiError> {
    let key = body.ok().and_then(|RawForm(bytes)| {
        form_urlencoded::parse(&bytes)
            .find(|(name, _)| name == link::KEY)
            .map(|(_, value)| value.into_owned())
    });
    Box::pin(open_link(state, request, headers, key, true)).await
}

async fn open_link(
    state: AppState,
    request: RealmRequest,
    headers: HeaderMap,
    key: Option<String>,
    confirmed: bool,
) -> Result<Response, ApiError> {
    let site = Site::load(&state, &request).await?;
    let allowed = !confirmed || site.same_origin(&headers);
    let login = match key.filter(|_| allowed) {
        Some(key) => {
            let cookies = BrowserCookies::of(&headers);
            state
                .oidc()
                .login
                .open_link(site.browser(request.tx.as_ref(), &cookies), &key, confirmed)
                .await?
        }
        None => Login::error(Message::ExpiredLink),
    };
    respond(&state, request, &headers, &site, login).await
}

/// Where identity providers send the browser back to.
pub(crate) async fn broker_endpoint(
    State(state): State<AppState>,
    Path(path): Path<BTreeMap<String, String>>,
    request: RealmRequest,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
) -> Result<Response, ApiError> {
    let site = Site::load(&state, &request).await?;
    let alias = path
        .get(path_param::ALIAS)
        .and_then(|alias| Alias::parse(alias).ok());
    let params =
        Params::parse(form_urlencoded::parse(query.unwrap_or_default().as_bytes()).into_owned());
    let login = match (alias, params) {
        (Some(alias), Ok(params)) => {
            let cookies = BrowserCookies::of(&headers);
            Box::pin(state.oidc().login.broker_endpoint(
                site.browser(request.tx.as_ref(), &cookies),
                &alias,
                &params,
            ))
            .await?
        }
        _ => Login::error(Message::InvalidRequest),
    };
    respond(&state, request, &headers, &site, login).await
}

/// The provider's answer posted by the browser (`response_mode=form_post`): the browser goes
/// on to the endpoint with the answer as its query. A post from the provider's site carries no
/// `SameSite=Lax` cookies; the top-level navigation that follows the redirect does.
pub(crate) async fn broker_endpoint_post(
    State(state): State<AppState>,
    Path(path): Path<BTreeMap<String, String>>,
    request: RealmRequest,
    body: Result<RawForm, RawFormRejection>,
) -> Result<Response, ApiError> {
    let site = Site::load(&state, &request).await?;
    request.tx.rollback().await?;
    let endpoint = path
        .get(path_param::ALIAS)
        .and_then(|alias| Alias::parse(alias).ok())
        .and_then(|alias| endpoint_url(site.issuer().url, &alias).ok());
    let Some(mut endpoint) = endpoint else {
        return Ok(StatusCode::BAD_REQUEST.into_response());
    };
    let query = body.map_or_else(
        |_| String::new(),
        |RawForm(bytes)| {
            form_urlencoded::Serializer::new(String::new())
                .extend_pairs(form_urlencoded::parse(&bytes))
                .finish()
        },
    );
    endpoint.set_query(Some(&query));
    Ok(match HeaderValue::from_str(endpoint.as_str()) {
        Ok(location) => (StatusCode::SEE_OTHER, [(LOCATION, location)]).into_response(),
        Err(_) => StatusCode::BAD_REQUEST.into_response(),
    })
}

/// The login page's button for an identity provider: signs the login in through it.
pub(crate) async fn broker_login(
    State(state): State<AppState>,
    Path(path): Path<BTreeMap<String, String>>,
    request: RealmRequest,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
) -> Result<Response, ApiError> {
    let site = Site::load(&state, &request).await?;
    let alias = path
        .get(path_param::ALIAS)
        .and_then(|alias| Alias::parse(alias).ok());
    let login = match (alias, session_of(query.as_deref())) {
        (Some(alias), Some(session)) => {
            let cookies = BrowserCookies::of(&headers);
            Box::pin(state.oidc().login.broker_login(
                site.browser(request.tx.as_ref(), &cookies),
                session,
                &alias,
            ))
            .await?
        }
        _ => Login::error(Message::InvalidRequest),
    };
    respond(&state, request, &headers, &site, login).await
}

/// The session a login action names in its query.
fn session_of(query: Option<&str>) -> Option<AuthenticationSessionId> {
    query_value(query, login_actions::SESSION)
        .and_then(|value| AuthenticationSessionId::from_str(&value).ok())
}

fn query_value(query: Option<&str>, name: &str) -> Option<String> {
    form_urlencoded::parse(query.unwrap_or_default().as_bytes())
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.into_owned())
}

/// Commits the request, renders `login`, then hands its events to listeners and its e-mails to
/// the realm's mail server.
async fn respond(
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
        .chain(BrowserCookies::of(headers).locale)
        .collect();
    let texts = texts(state, &request, headers, &preferred).await?;
    let emails = mail::compose(
        state,
        request.tx.as_ref(),
        &request.realm,
        &login.mails,
        &texts.locale,
    )
    .await?;
    let providers = offered_providers(state, &request, &login).await?;
    request.tx.commit().await?;
    super::logout::notify_clients(state, &site.issuer(), site.realm(), &login.logged_out);
    let response = render(state, site, &texts, &login, &providers);
    mail::deliver(state, request.realm.email.as_ref(), emails);
    futures::future::join_all(login.events.into_iter().map(Dispatch::send)).await;
    Ok(response)
}

/// The identity providers a flow page `login` shows offers buttons for: enabled, for logging
/// in, and shown; none for other pages or while brokering is off.
async fn offered_providers(
    state: &AppState,
    request: &RealmRequest,
    login: &Login,
) -> Result<Vec<IdentityProvider>, ApiError> {
    let page = matches!(login.outcome, Outcome::Page { .. });
    if !page || state.config().brokering.is_none() {
        return Ok(Vec::new());
    }
    Ok(request
        .tx
        .identity_providers()
        .list(request.realm.context(), None, Page::ALL)
        .await?
        .into_iter()
        .filter(|provider| provider.allows_login() && provider.visibility == LoginVisibility::Shown)
        .collect())
}

/// The links of a flow page.
struct FlowLinks {
    login: String,
    registration: Option<String>,
    reset_credentials: Option<String>,
    identity_providers: Vec<ProviderButton>,
    locales: Vec<LocaleChoice>,
}

/// The page in a locale the realm offers.
struct LocaleChoice {
    tag: String,
    url: String,
    current: bool,
}

/// A button of the login page for an identity provider.
struct ProviderButton {
    name: String,
    url: String,
}

impl FlowLinks {
    fn buttons(&self) -> Vec<ProviderLink<'_>> {
        self.identity_providers
            .iter()
            .map(|button| ProviderLink {
                name: &button.name,
                url: &button.url,
            })
            .collect()
    }

    fn locale_links(&self) -> Vec<LocaleLink<'_>> {
        self.locales
            .iter()
            .map(|choice| LocaleLink {
                tag: &choice.tag,
                url: &choice.url,
                current: choice.current,
            })
            .collect()
    }

    fn view<'a>(
        &'a self,
        buttons: &'a [ProviderLink<'a>],
        locales: &'a [LocaleLink<'a>],
        cancellable: bool,
    ) -> Links<'a> {
        Links {
            locales,
            login: Some(&self.login),
            registration: self.registration.as_deref(),
            reset_credentials: self.reset_credentials.as_deref(),
            identity_providers: buttons,
            cancellable,
        }
    }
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
        .unwrap_or_else(|| mail::realm_locale(realm))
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
    let theme = state.oidc().theme.as_ref();
    match theme.render(view, audience) {
        Ok(html) => with_headers(
            (status, [(CONTENT_TYPE, content::HTML)], html).into_response(),
            theme.script_hash(view).and_then(csp::script_policy),
        ),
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

fn render(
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
        } => {
            let action = site.action(*session);
            let links = FlowLinks {
                locales: site.locale_choices(*session, login.flow, &texts.locale),
                ..site.links(*session, providers)
            };
            let buttons = links.buttons();
            let locales = links.locale_links();
            page(
                StatusCode::OK,
                View::Flow {
                    page: shown,
                    action: &action,
                    links: links.view(&buttons, &locales, login.cancellable),
                },
            )
        }
        Outcome::Respond(AuthorizationResponse::Redirect(url)) | Outcome::Redirect(url) => {
            redirect(url)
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
        Outcome::Confirm { key } => {
            let action = site.action_token_endpoint();
            page(
                StatusCode::OK,
                View::ConfirmLink {
                    action: &action,
                    key,
                },
            )
        }
    };
    let headers = site
        .set_cookies(&login.cookies)
        .into_iter()
        .chain(site.picked_locale_cookie())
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

/// Failures of the headless API that are not flow messages.
mod headless_error {
    pub(super) const DISABLED: &str = "headless_login_disabled";
    pub(super) const PKCE_REQUIRED: &str = "pkce_required";
    pub(super) const MALFORMED: &str = "malformed_request";
}

/// Random bytes in a headless session token.
const HEADLESS_TOKEN_BYTES: usize = 32;

#[derive(serde::Serialize)]
pub(crate) struct HeadlessStarted {
    /// Proves the following requests continue this login; send it with every answer.
    session_token: String,
    #[serde(flatten)]
    step: HeadlessStep,
}

#[derive(serde::Deserialize)]
pub(crate) struct HeadlessAnswer {
    session: AuthenticationSessionId,
    session_token: String,
    #[serde(default)]
    fields: std::collections::BTreeMap<String, String>,
}

fn headless_failure(status: StatusCode, error: &str) -> Response {
    (
        status,
        axum::Json(HeadlessStep::Failed {
            error: error.to_owned(),
        }),
    )
        .into_response()
}

/// Starts a login through the JSON API for a client that allows it; PKCE is mandatory.
pub(crate) async fn headless_start(
    State(state): State<AppState>,
    request: RealmRequest,
    body: Result<
        axum::Json<std::collections::BTreeMap<String, String>>,
        axum::extract::rejection::JsonRejection,
    >,
) -> Result<Response, ApiError> {
    let Ok(axum::Json(pairs)) = body else {
        return Ok(headless_failure(
            StatusCode::BAD_REQUEST,
            headless_error::MALFORMED,
        ));
    };
    let Ok(params) = Params::parse(pairs) else {
        return Ok(headless_failure(
            StatusCode::BAD_REQUEST,
            headless_error::MALFORMED,
        ));
    };
    let client = match params
        .get(param::CLIENT_ID)
        .and_then(|id| kc_model::ClientIdentifier::parse(id).ok())
    {
        Some(id) => {
            request
                .tx
                .clients()
                .get_by_client_id(request.realm.context(), &id)
                .await?
        }
        None => None,
    };
    let enabled = client
        .as_ref()
        .and_then(kc_model::Client::oidc)
        .is_some_and(|settings| settings.headless_login == kc_model::HeadlessLogin::Enabled);
    if !enabled {
        return Ok(headless_failure(
            StatusCode::FORBIDDEN,
            headless_error::DISABLED,
        ));
    }
    if params.get(param::CODE_CHALLENGE).is_none() {
        return Ok(headless_failure(
            StatusCode::BAD_REQUEST,
            headless_error::PKCE_REQUIRED,
        ));
    }
    let site = Site::load(&state, &request).await?;
    let token = kc_crypto::random_token(HEADLESS_TOKEN_BYTES).map_err(ApiError::from)?;
    let cookies = BrowserCookies {
        binding: Some(token.clone()),
        identity: None,
        restart: None,
        locale: None,
    };
    let login = Box::pin(
        state
            .oidc()
            .login
            .authorize(site.browser(request.tx.as_ref(), &cookies), &params),
    )
    .await?;
    request.tx.commit().await?;
    let step = HeadlessStep::of(&login);
    futures::future::join_all(login.events.into_iter().map(Dispatch::send)).await;
    Ok(no_store_json(HeadlessStarted {
        session_token: token.expose().to_owned(),
        step,
    }))
}

/// Answers the current challenge of a headless login.
pub(crate) async fn headless_continue(
    State(state): State<AppState>,
    request: RealmRequest,
    body: Result<axum::Json<HeadlessAnswer>, axum::extract::rejection::JsonRejection>,
) -> Result<Response, ApiError> {
    let Ok(axum::Json(answer)) = body else {
        return Ok(headless_failure(
            StatusCode::BAD_REQUEST,
            headless_error::MALFORMED,
        ));
    };
    let site = Site::load(&state, &request).await?;
    let cookies = BrowserCookies {
        binding: Some(Secret::new(answer.session_token)),
        identity: None,
        restart: None,
        locale: None,
    };
    let login = Box::pin(state.oidc().login.answer(
        site.browser(request.tx.as_ref(), &cookies),
        answer.session,
        Form::new(answer.fields),
    ))
    .await?;
    request.tx.commit().await?;
    let step = HeadlessStep::of(&login);
    futures::future::join_all(login.events.into_iter().map(Dispatch::send)).await;
    Ok(no_store_json(step))
}

fn no_store_json(body: impl serde::Serialize) -> Response {
    (
        [(CACHE_CONTROL, HeaderValue::from_static(content::NO_STORE))],
        axum::Json(body),
    )
        .into_response()
}
