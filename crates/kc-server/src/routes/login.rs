use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::str::FromStr;
use std::sync::Arc;

use axum::extract::rejection::RawFormRejection;
use axum::extract::{Path, RawForm, RawQuery, State};
use axum::http::header::{
    ACCEPT_LANGUAGE, CACHE_CONTROL, CONTENT_SECURITY_POLICY, CONTENT_TYPE, LOCATION, ORIGIN,
    SET_COOKIE,
};
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use chrono::Utc;
use futures::future::try_join_all;
use kc_authn::{Form, Message, Page as FlowPage, Widget};
use kc_broker::endpoint_url;
use kc_broker::vocabulary::path as broker_path;
use kc_core::Dispatch;
use kc_crypto::x509::{Certificate, KeyPurpose};
use kc_crypto::{KeyRing, random_token};
use kc_login::headless::HeadlessStep;
use kc_login::vocabulary::{field as login_field, link};
use kc_login::{Browser, Cookies, FormToken, Login, LoginFlow, Outcome, Posted, Step};
use kc_media::MediaType;
use kc_model::realm::ThemeSettings;
use kc_model::{
    Alias, AuthenticationSessionId, IdentityProvider, Locale, LoginVisibility, Organization,
    Quotas, Realm, Secret, StringMap, Timestamp, UserAgent,
};
use kc_oidc::authorize::AuthorizationResponse;
use kc_oidc::vocabulary::param;
use kc_oidc::{Issuer, Params};
use kc_saml::Received;
use kc_storage::{Page, TenantTransaction};
use kc_theme::{Audience, Links, LocaleLink, ProviderLink, View};
use kc_xmlsec::Limits;
use url::Url;
use url::form_urlencoded;

use super::cookies::{BrowserCookies, CookieScope};
use super::cors::with_headers;
use super::locale::negotiate_locale;
use super::{brand, broker_saml};
use super::{csp, mail};
use crate::client_certificates::ClientCertificates;
use crate::context::RealmRequest;
use crate::error::ApiError;
use crate::paths::resources as resource_paths;
use crate::paths::{
    DEVICE, LOGIN_ACTIONS, RESOURCES, fetch_metadata, login_actions, param as path_param, separator,
};
use crate::state::AppState;

mod content {
    pub(super) const NO_STORE: &str = "no-store";
}

/// What rendering and cookies need about the realm.
#[derive(Clone)]
pub(super) struct Site {
    issuer: String,
    keys: Arc<KeyRing>,
    now: Timestamp,
    realm: Realm,
    /// The locale the user picked on this request (`kc_locale`), one the realm supports.
    picked: Option<Locale>,
    cookies: CookieScope,
    ip_address: Option<IpAddr>,
    user_agent: Option<UserAgent>,
    /// The browser's TLS client certificate, chaining to the server's trust anchors if any.
    client_certificate: Option<Certificate>,
    /// The tenant's quotas: its own, else the server's.
    quotas: Quotas,
    /// The organization whose theme the pages show, over the realm's.
    brand: Option<Organization>,
}

impl Site {
    pub(super) async fn load(state: &AppState, request: &RealmRequest) -> Result<Self, ApiError> {
        let keys = state
            .oidc()
            .keys
            .key_ring(request.tx.as_ref(), request.realm.context())
            .await?;
        let issuer = state.issuer(&request.tenant, &request.realm);
        let own_host = state.config().tenancy.resolution.own_host(&request.tenant);
        let now = Utc::now();
        let trust = state
            .oidc()
            .client_certificates
            .as_deref()
            .and_then(ClientCertificates::trust);
        let client_certificate = request
            .client_certificate
            .as_ref()
            .filter(|chain| {
                trust.is_none_or(|trust| trust.verify(chain, now, KeyPurpose::ClientAuth).is_ok())
            })
            .map(|chain| chain.leaf().clone());
        Ok(Self {
            cookies: CookieScope::of(&issuer, own_host, &request.realm.name),
            issuer,
            keys,
            now,
            realm: request.realm.clone(),
            quotas: state.quotas(&request.tenant),
            picked: None,
            brand: None,
            ip_address: request.ip_address,
            user_agent: request.user_agent.clone(),
            client_certificate,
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

    /// The site whose pages show `brand`'s theme over the realm's.
    pub(super) fn branded(self, brand: Option<Organization>) -> Self {
        Self { brand, ..self }
    }

    /// The settings the pages show.
    fn shown(&self) -> ThemeSettings {
        self.brand.as_ref().map_or_else(
            || self.realm.theme.clone(),
            |brand| brand.theme.over(&self.realm.theme),
        )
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
            ip_address: self.ip_address,
            user_agent: self.user_agent.as_ref(),
            binding: cookies.binding.as_ref(),
            identity: cookies.identity.as_deref(),
            restart: cookies.restart.as_deref(),
            locale: self.picked.as_ref(),
            client_certificate: self.client_certificate.as_ref(),
            quotas: self.quotas,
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

    /// The request comes from the realm's own pages, or says nothing about where it comes from
    /// (neither `Origin` nor fetch metadata, as from clients other than browsers). Without an
    /// `Origin`, or with an opaque one (sent when the referrer policy hides it), it counts only
    /// when the browser's fetch metadata says the request is same-origin.
    pub(super) fn same_origin(&self, headers: &HeaderMap) -> bool {
        let header = |name: &str| headers.get(name).and_then(|value| value.to_str().ok());
        let site = header(fetch_metadata::SITE);
        match header(ORIGIN.as_str()) {
            None if site.is_none() => true,
            None | Some(fetch_metadata::OPAQUE_ORIGIN) => site == Some(fetch_metadata::SAME_ORIGIN),
            Some(origin) => self
                .url()
                .is_some_and(|url| url.origin().ascii_serialization() == origin),
        }
    }

    /// Where the logout confirmation form posts to.
    pub(super) fn logout_action(&self) -> String {
        [self.issuer.as_str(), LOGIN_ACTIONS, login_actions::LOGOUT].concat()
    }

    /// The current page of `session`, or with `path` one of its login actions.
    fn session_url(&self, session: AuthenticationSessionId, path: &str) -> String {
        [
            self.issuer.as_str(),
            LOGIN_ACTIONS,
            separator::PATH,
            &session.to_string(),
            path,
        ]
        .concat()
    }

    /// The path of the realm's resources, below the issuer's path so the pages' assets load
    /// from whichever host of the tenant shows the page; those of the organization whose theme
    /// the pages show below them.
    fn resources(&self) -> String {
        let path = Url::parse(&self.issuer)
            .map(|issuer| issuer.path().trim_end_matches(separator::PATH).to_owned())
            .unwrap_or_default();
        let organization = self
            .brand
            .as_ref()
            .map(|brand| {
                [
                    resource_paths::ORGANIZATIONS,
                    separator::PATH,
                    &brand.id.to_string(),
                ]
                .concat()
            })
            .unwrap_or_default();
        [path.as_str(), RESOURCES, &organization].concat()
    }

    /// Where the forms of `session`'s page `step` post to.
    fn action(&self, session: AuthenticationSessionId, step: Step) -> String {
        self.session_url(session, &[separator::PATH, &step.to_string()].concat())
    }

    /// The current page of `session` in each locale the realm offers; none unless it offers
    /// several.
    fn locale_choices(
        &self,
        session: AuthenticationSessionId,
        current: &Locale,
    ) -> Vec<LocaleChoice> {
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
                        self.session_url(session, "").as_str(),
                        QUERY_START,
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
                .then(|| self.session_url(session, path))
        };
        FlowLinks {
            login: self.session_url(session, login_actions::AUTHENTICATE),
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

    /// The realm's cookies the browser sent.
    pub(super) fn cookies(&self, headers: &HeaderMap) -> BrowserCookies {
        self.cookies.read(headers)
    }

    /// Removes the browser's identity cookie.
    pub(super) fn cleared_identity(&self) -> Option<HeaderValue> {
        self.cookies.cleared_identity()
    }

    fn set_cookies(&self, cookies: &Cookies) -> Vec<HeaderValue> {
        self.cookies
            .set(cookies, self.now)
            .into_iter()
            .chain(
                self.picked
                    .as_ref()
                    .and_then(|locale| self.cookies.locale(locale)),
            )
            .collect()
    }
}

const QUERY_START: &str = "?";

/// Random bytes in a page's CSP nonce.
const CSP_NONCE_BYTES: usize = 16;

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
    let cookies = site.cookies(&headers);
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
        return Ok(html(
            &state,
            &site,
            &texts,
            StatusCode::OK,
            View::DeviceEntry {
                action: &action,
                message: None,
            },
        ));
    };
    let cookies = site.cookies(&headers);
    let login = Box::pin(
        state
            .oidc()
            .login
            .verify_device(site.browser(request.tx.as_ref(), &cookies), &user_code),
    )
    .await?;
    let providers = offered_providers(&state, &request, &login).await?;
    let site = site.branded(brand::of(&request, &login).await?);
    request.tx.commit().await?;
    let response = render(&state, &site, &texts, &login, &providers);
    futures::future::join_all(login.events.into_iter().map(Dispatch::send)).await;
    Ok(response)
}

/// The answer to a page of an authentication session, posted from the realm's own pages with
/// the page's token.
pub(crate) async fn authenticate(
    State(state): State<AppState>,
    Path(path): Path<BTreeMap<String, String>>,
    request: RealmRequest,
    headers: HeaderMap,
    body: Result<RawForm, RawFormRejection>,
) -> Result<Response, ApiError> {
    let site = Site::load(&state, &request).await?;
    let step = path
        .get(path_param::STEP)
        .and_then(|step| step.parse::<Step>().ok());
    let form = body
        .ok()
        .filter(|_| site.same_origin(&headers))
        .map(|RawForm(bytes)| Form::new(form_urlencoded::parse(&bytes).into_owned()));
    let posted = step.zip(form.as_ref()).and_then(|(step, form)| {
        form.get(login_field::FORM_TOKEN).map(|token| Posted {
            step,
            token: FormToken::new(token),
        })
    });
    let login = match (session_in(&path), posted, form) {
        (Some(session), Some(posted), Some(form)) => {
            let cookies = site.cookies(&headers);
            Box::pin(state.oidc().login.answer_page(
                site.browser(request.tx.as_ref(), &cookies),
                session,
                &posted,
                form,
            ))
            .await?
        }
        _ => Login::error(Message::InvalidRequest),
    };
    respond(&state, request, &headers, &site, login).await
}

/// The page an authentication session is at, e.g. in the locale the query picks (`kc_locale`).
pub(crate) async fn current(
    State(state): State<AppState>,
    Path(path): Path<BTreeMap<String, String>>,
    request: RealmRequest,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
) -> Result<Response, ApiError> {
    let picked = query_value(query.as_deref(), param::LOCALE);
    let site = Site::load(&state, &request)
        .await?
        .picking(picked.as_deref());
    let login = match session_in(&path) {
        Some(session) => {
            let cookies = site.cookies(&headers);
            Box::pin(
                state
                    .oidc()
                    .login
                    .current(site.browser(request.tx.as_ref(), &cookies), session),
            )
            .await?
        }
        None => Login::error(Message::InvalidRequest),
    };
    respond(&state, request, &headers, &site, login).await
}

/// Shows the login form of a session (back from registration or credential reset).
pub(crate) async fn login_form(
    State(state): State<AppState>,
    Path(path): Path<BTreeMap<String, String>>,
    request: RealmRequest,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    Box::pin(switch(state, request, headers, &path, LoginFlow::Browser)).await
}

pub(crate) async fn registration(
    State(state): State<AppState>,
    Path(path): Path<BTreeMap<String, String>>,
    request: RealmRequest,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    Box::pin(switch(
        state,
        request,
        headers,
        &path,
        LoginFlow::Registration,
    ))
    .await
}

pub(crate) async fn reset_credentials(
    State(state): State<AppState>,
    Path(path): Path<BTreeMap<String, String>>,
    request: RealmRequest,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    Box::pin(switch(
        state,
        request,
        headers,
        &path,
        LoginFlow::ResetCredentials,
    ))
    .await
}

async fn switch(
    state: AppState,
    request: RealmRequest,
    headers: HeaderMap,
    path: &BTreeMap<String, String>,
    flow: LoginFlow,
) -> Result<Response, ApiError> {
    let site = Site::load(&state, &request).await?;
    let login = match session_in(path) {
        Some(session) => {
            let cookies = site.cookies(&headers);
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
            let cookies = site.cookies(&headers);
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
    let query = query.unwrap_or_default();
    let pairs: Vec<(String, String)> = form_urlencoded::parse(query.as_bytes())
        .into_owned()
        .collect();
    if broker_saml::carries_message(&pairs) {
        let received = Received::from_redirect(&query, &Limits::default());
        return Box::pin(broker_saml::answered(
            state, request, headers, site, alias, pairs, received,
        ))
        .await;
    }
    let params = Params::parse(pairs);
    let login = match (alias, params) {
        (Some(alias), Ok(params)) => {
            let cookies = site.cookies(&headers);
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
/// `SameSite=Lax` cookies; the top-level navigation that follows the redirect does. SAML
/// messages are taken as posted.
pub(crate) async fn broker_endpoint_post(
    State(state): State<AppState>,
    Path(path): Path<BTreeMap<String, String>>,
    request: RealmRequest,
    headers: HeaderMap,
    body: Result<RawForm, RawFormRejection>,
) -> Result<Response, ApiError> {
    let site = Site::load(&state, &request).await?;
    let alias = path
        .get(path_param::ALIAS)
        .and_then(|alias| Alias::parse(alias).ok());
    let pairs: Vec<(String, String)> = body
        .as_ref()
        .map(|RawForm(bytes)| form_urlencoded::parse(bytes).into_owned().collect())
        .unwrap_or_default();
    if broker_saml::carries_message(&pairs) {
        let received = Received::from_post(
            pairs
                .iter()
                .map(|(name, value)| (name.as_str(), value.as_str())),
            &Limits::default(),
        );
        return Box::pin(broker_saml::answered(
            state, request, headers, site, alias, pairs, received,
        ))
        .await;
    }
    request.tx.rollback().await?;
    let endpoint = alias.and_then(|alias| endpoint_url(site.issuer().url, &alias).ok());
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
            let cookies = site.cookies(&headers);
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

/// The session a login action's path names.
fn session_in(path: &BTreeMap<String, String>) -> Option<AuthenticationSessionId> {
    path.get(path_param::SESSION)
        .and_then(|session| AuthenticationSessionId::from_str(session).ok())
}

/// The session a provider's login button names in its query.
fn session_of(query: Option<&str>) -> Option<AuthenticationSessionId> {
    query_value(query, login_actions::SESSION)
        .and_then(|value| AuthenticationSessionId::from_str(&value).ok())
}

fn query_value(query: Option<&str>, name: &str) -> Option<String> {
    form_urlencoded::parse(query.unwrap_or_default().as_bytes())
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.into_owned())
}

/// Queues `login`'s e-mails, commits the request, renders `login`, then hands its events to
/// listeners and wakes the outbox job.
pub(super) async fn respond(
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
    mail::queue(request.tx.as_ref(), &request.realm, emails, Utc::now()).await?;
    let providers = offered_providers(state, &request, &login).await?;
    let brand = brand::of(&request, &login).await?;
    request.tx.commit().await?;
    super::logout::notify_clients(state, &site.issuer(), site.realm(), &login.logged_out);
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
async fn offered_providers(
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

    /// The links of `login`'s page.
    fn view<'a>(
        &'a self,
        buttons: &'a [ProviderLink<'a>],
        locales: &'a [LocaleLink<'a>],
        login: &Login,
    ) -> Links<'a> {
        Links {
            locales,
            login: Some(&self.login),
            registration: self.registration.as_deref(),
            reset_credentials: self.reset_credentials.as_deref(),
            identity_providers: buttons,
            cancellable: login.cancellable,
            restart: login.restartable,
            another_way: login.another_way,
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
pub(super) fn html(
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
        .map(|value| (SET_COOKIE, value));
    with_headers(response, headers)
}

/// Frames no other origin.
static NO_FRAMES: BTreeSet<String> = BTreeSet::new();

/// Headers of every page and redirect: no caching, and the realm's security headers.
pub(super) fn page_headers(realm: &Realm) -> impl Iterator<Item = (HeaderName, HeaderValue)> + '_ {
    framed_page_headers(realm, &NO_FRAMES)
}

/// The page headers, with the realm's Content Security Policy letting the page frame
/// `frames`.
fn framed_page_headers<'a>(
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
        ..BrowserCookies::default()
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
        ..BrowserCookies::default()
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
        [(
            CACHE_CONTROL,
            const { HeaderValue::from_static(content::NO_STORE) },
        )],
        axum::Json(body),
    )
        .into_response()
}
