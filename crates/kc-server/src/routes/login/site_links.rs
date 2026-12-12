use axum::http::{HeaderMap, HeaderValue};
use kc_broker::vocabulary::path as broker_path;
use kc_login::vocabulary::link;
use kc_login::{Cookies, LoginFlow, Step};
use kc_model::{Alias, AuthenticationSessionId, IdentityProvider, Locale, Secret};
use kc_oidc::vocabulary::param;
use url::Url;
use url::form_urlencoded;

use crate::paths::resources as resource_paths;
use crate::paths::{LOGIN_ACTIONS, RESOURCES, login_actions, separator};
use crate::routes::cookies::BrowserCookies;

use super::Site;
use super::flow_links::{FlowLinks, LocaleChoice, ProviderButton};

const QUERY_START: &str = "?";

impl Site {
    /// Where the logout confirmation form posts to.
    pub(in crate::routes) fn logout_action(&self) -> String {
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
    pub(super) fn resources(&self) -> String {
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
    pub(super) fn action(&self, session: AuthenticationSessionId, step: Step) -> String {
        self.session_url(session, &[separator::PATH, &step.to_string()].concat())
    }

    /// The current page of `session` in each locale the realm offers; none unless it offers
    /// several.
    pub(super) fn locale_choices(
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
    pub(super) fn links(
        &self,
        session: AuthenticationSessionId,
        providers: &[IdentityProvider],
    ) -> FlowLinks {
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
    pub(super) fn broker_login(&self, alias: &Alias, session: AuthenticationSessionId) -> String {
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
    pub(super) fn action_token_endpoint(&self) -> String {
        [self.issuer.as_str(), link::PATH].concat()
    }

    /// The realm's cookies the browser sent.
    pub(in crate::routes) fn cookies(&self, headers: &HeaderMap) -> BrowserCookies {
        self.cookies.read(headers)
    }

    /// Gives the browser `secret` as its binding secret.
    pub(in crate::routes) fn binding_cookie(&self, secret: &Secret) -> Option<HeaderValue> {
        self.cookies.binding(secret)
    }

    /// Removes the browser's identity cookie.
    pub(in crate::routes) fn cleared_identity(&self) -> Option<HeaderValue> {
        self.cookies.cleared_identity()
    }

    pub(super) fn set_cookies(&self, cookies: &Cookies) -> Vec<HeaderValue> {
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
