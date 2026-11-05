mod assets;
mod files;
mod model;
mod realm_style;
pub mod vocabulary;

use std::error::Error;
use std::fmt;

use kc_authn::{Message, Page};
use kc_i18n::{Catalog, Escaping, Undefined, environment};
use kc_model::realm::{RememberMe, ThemeSettings};
use kc_model::{ImageSlot, Locale, Realm, StringMap};
use minijinja::value::Serde;
use minijinja::{Environment, Value, context};
use serde::Serialize;
use url::Url;

use crate::assets::below;
pub use crate::assets::{Asset, Assets};
pub use crate::files::{Ignored, ThemeFiles, built_in_files};
use crate::model::{FormModel, PageModel};
pub use crate::realm_style::{RealmStyle, image_path};
use crate::vocabulary::{asset, locale, template};

/// Submits the form post response.
pub const FORM_POST_SCRIPT: &str = "document.forms[0].submit()";

/// Follows the front-channel logout page's continue link once its iframes loaded.
pub const FRONTCHANNEL_LOGOUT_SCRIPT: &str =
    "onload=function(){location.replace(document.links.next.href)}";

/// Submits the front-channel logout page's continue form once its iframes loaded.
pub const FRONTCHANNEL_LOGOUT_FORM_SCRIPT: &str = "onload=function(){document.forms[0].submit()}";

/// A page the server shows in the browser.
#[derive(Debug, Clone, Copy)]
pub enum View<'a> {
    /// A page of the authentication flow or of a required action; its forms post to `action`
    /// with `token`, which proves the browser was shown the page.
    Flow {
        page: &'a Page,
        action: &'a str,
        token: &'a str,
        links: Links<'a>,
    },
    /// Tells the user `message`; `link` leads back to the application.
    Info {
        message: Message,
        link: Option<&'a Url>,
    },
    /// Asks whether to open an action link in this browser; the answer posts `key` to `action`.
    ConfirmLink {
        action: &'a str,
        key: &'a str,
    },
    /// Posts the authorization response to the client (`response_mode=form_post`).
    FormPost {
        action: &'a Url,
        fields: &'a [(String, String)],
    },
    /// Asks the user to confirm the logout; the form posts `confirmation` back to `action`.
    ConfirmLogout {
        action: &'a str,
        confirmation: &'a str,
    },
    /// Loads each client's front-channel logout URL in an iframe, then goes on as `next`
    /// says, or says the user is logged out.
    FrontchannelLogout {
        urls: &'a [Url],
        next: Option<Next<'a>>,
    },
    LoggedOut,
    Error {
        message: Message,
    },
    /// Asks for the user code a device shows; the form submits to `action`.
    DeviceEntry {
        action: &'a str,
        message: Option<Message>,
    },
    DeviceApproved,
    /// An error whose text the realm names by key (e.g. a deny-access step's message).
    Problem {
        key: &'a str,
    },
}

/// Where a page sends the browser once it is done.
#[derive(Debug, Clone, Copy)]
pub enum Next<'a> {
    Redirect(&'a Url),
    /// A form posting `fields` to `action`.
    Post {
        action: &'a Url,
        fields: &'a [(String, String)],
    },
}

/// Where the links of a flow page lead: back to the login form, to the flows the realm lets
/// users switch to, and to the identity providers the login page offers.
#[derive(Debug, Clone, Copy, Default, Serialize)]
pub struct Links<'a> {
    pub login: Option<&'a str>,
    pub registration: Option<&'a str>,
    pub reset_credentials: Option<&'a str>,
    pub identity_providers: &'a [ProviderLink<'a>],
    /// The page shows an action the client asked for, which the user may cancel.
    pub cancellable: bool,
    /// The page knows the user and offers to start the login over.
    pub restart: bool,
    /// The page shows one of several ways to authenticate and offers the others.
    pub another_way: bool,
    /// The page in each locale the realm offers; empty unless it offers several.
    pub locales: &'a [LocaleLink<'a>],
}

/// The page in another locale.
#[derive(Debug, Clone, Copy, Serialize)]
pub struct LocaleLink<'a> {
    pub tag: &'a str,
    pub url: &'a str,
    /// The page is shown in this locale.
    pub current: bool,
}

/// A button of the login page signing in through an identity provider.
#[derive(Debug, Clone, Copy, Serialize)]
pub struct ProviderLink<'a> {
    /// The provider's display name, else its alias.
    pub name: &'a str,
    pub url: &'a str,
}

/// Who a page is rendered for.
#[derive(Debug, Clone, Copy)]
pub struct Audience<'a> {
    pub realm: &'a Realm,
    /// The settings the page shows: the realm's, or an organization's over them at a login
    /// for the organization.
    pub theme: &'a ThemeSettings,
    /// The name the page shows: the realm's, or the organization's.
    pub name: &'a str,
    pub locale: &'a Locale,
    /// The realm's own texts for `locale`; they win over the theme's.
    pub texts: &'a StringMap,
    /// The path of the realm's resources, where the pages' assets are (`{realm}/resources`),
    /// so they load from the host showing the page.
    pub resources: &'a str,
}

impl<'a> Audience<'a> {
    /// A page of the realm itself: its settings and its display name, else its name.
    pub fn of_realm(
        realm: &'a Realm,
        locale: &'a Locale,
        texts: &'a StringMap,
        resources: &'a str,
    ) -> Self {
        Self {
            realm,
            theme: &realm.theme,
            name: realm.display_name.as_deref().unwrap_or(realm.name.as_str()),
            locale,
            texts,
            resources,
        }
    }
}

/// Turns views into HTML.
pub trait PageRenderer: Send + Sync {
    /// `view` as a page whose inline scripts and styles carry `nonce`, the response's CSP
    /// nonce; no other inline script or style may run.
    fn render(
        &self,
        view: View<'_>,
        audience: Audience<'_>,
        nonce: &str,
    ) -> Result<String, ThemeError>;

    /// Locales the renderer has texts for.
    fn locales(&self) -> Vec<&str>;

    /// The asset `name` its pages load.
    fn asset(&self, name: &str) -> Option<&Asset>;
}

/// The built-in theme: minijinja templates with HTML auto-escaping, JSON message bundles and
/// assets addressed by their content.
pub struct Theme {
    env: Environment<'static>,
    catalog: Catalog,
    assets: Assets,
}

#[derive(Debug)]
pub struct ThemeError(Box<dyn Error + Send + Sync>);

impl fmt::Display for ThemeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl Error for ThemeError {}

impl ThemeError {
    /// Building a theme failed for `reason`, e.g. a task building it stopped.
    pub fn new(reason: impl Error + Send + Sync + 'static) -> Self {
        Self(Box::new(reason))
    }
}

/// Stands in for a theme that could not be built: every page fails with why.
#[derive(Debug)]
pub struct UnavailableTheme(String);

impl UnavailableTheme {
    #[must_use]
    pub fn new(reason: &ThemeError) -> Self {
        Self(reason.to_string())
    }
}

impl PageRenderer for UnavailableTheme {
    fn render(&self, _: View<'_>, _: Audience<'_>, _: &str) -> Result<String, ThemeError> {
        Err(ThemeError(self.0.clone().into()))
    }

    fn locales(&self) -> Vec<&str> {
        Vec::new()
    }

    fn asset(&self, _: &str) -> Option<&Asset> {
        None
    }
}

pub(crate) const TEMPLATES: [(&str, &str); 39] = [
    (
        template::REGISTER,
        include_str!("../templates/register.html"),
    ),
    (
        template::RESET_CREDENTIALS,
        include_str!("../templates/reset-credentials.html"),
    ),
    (
        template::HUMAN_CHECK,
        include_str!("../templates/human-check.html"),
    ),
    (
        template::EMAIL_SENT,
        include_str!("../templates/email-sent.html"),
    ),
    (
        template::VERIFY_EMAIL,
        include_str!("../templates/verify-email.html"),
    ),
    (
        template::REVIEW_PROFILE,
        include_str!("../templates/review-profile.html"),
    ),
    (
        template::CONFIRM_LINK_IDP,
        include_str!("../templates/idp-confirm-link.html"),
    ),
    (
        template::CONFIRM_CERTIFICATE,
        include_str!("../templates/x509-confirm.html"),
    ),
    (
        template::LINK_EMAIL_IDP,
        include_str!("../templates/idp-link-email.html"),
    ),
    (template::INFO, include_str!("../templates/info.html")),
    (
        template::CONFIRM_LINK,
        include_str!("../templates/confirm-link.html"),
    ),
    (template::BASE, include_str!("../templates/base.html")),
    (template::MACROS, include_str!("../templates/macros.html")),
    (template::LOGIN, include_str!("../templates/login.html")),
    (
        template::USERNAME,
        include_str!("../templates/username.html"),
    ),
    (
        template::PASSWORD,
        include_str!("../templates/password.html"),
    ),
    (template::OTP, include_str!("../templates/otp.html")),
    (
        template::UPDATE_PASSWORD,
        include_str!("../templates/update-password.html"),
    ),
    (
        template::CONFIGURE_TOTP,
        include_str!("../templates/configure-totp.html"),
    ),
    (template::CONSENT, include_str!("../templates/consent.html")),
    (template::TERMS, include_str!("../templates/terms.html")),
    (
        template::DELETE_CREDENTIAL,
        include_str!("../templates/delete-credential.html"),
    ),
    (
        template::DELETE_ACCOUNT,
        include_str!("../templates/delete-account.html"),
    ),
    (
        template::UPDATE_PROFILE,
        include_str!("../templates/update-profile.html"),
    ),
    (
        template::JOIN_ORGANIZATION,
        include_str!("../templates/join-organization.html"),
    ),
    (
        template::SELECT_ORGANIZATION,
        include_str!("../templates/select-organization.html"),
    ),
    (
        template::UPDATE_EMAIL,
        include_str!("../templates/update-email.html"),
    ),
    (
        template::SELECT_AUTHENTICATOR,
        include_str!("../templates/select-authenticator.html"),
    ),
    (template::DEVICE, include_str!("../templates/device.html")),
    (
        template::DEVICE_APPROVED,
        include_str!("../templates/device-approved.html"),
    ),
    (
        template::WEBAUTHN_AUTHENTICATE,
        include_str!("../templates/webauthn-authenticate.html"),
    ),
    (
        template::WEBAUTHN_REGISTER,
        include_str!("../templates/webauthn-register.html"),
    ),
    (
        template::RECOVERY_CODE,
        include_str!("../templates/recovery-code.html"),
    ),
    (
        template::CONFIGURE_RECOVERY_CODES,
        include_str!("../templates/configure-recovery-codes.html"),
    ),
    (template::ERROR, include_str!("../templates/error.html")),
    (
        template::LOGOUT_CONFIRM,
        include_str!("../templates/logout-confirm.html"),
    ),
    (
        template::FRONTCHANNEL_LOGOUT,
        include_str!("../templates/frontchannel-logout.html"),
    ),
    (
        template::LOGGED_OUT,
        include_str!("../templates/logged-out.html"),
    ),
    (
        template::FORM_POST,
        include_str!("../templates/form-post.html"),
    ),
];

const BUNDLES: [(&str, &str); 2] = [
    (locale::ENGLISH, include_str!("../messages/en.json")),
    (locale::POLISH, include_str!("../messages/pl.json")),
];

impl Theme {
    /// The templates and bundles compiled into the binary.
    pub fn built_in() -> Result<Self, ThemeError> {
        Self::with_files(&ThemeFiles::default())
    }

    /// The built-in theme with the templates and assets `files` replace; a template that does
    /// not parse is an error.
    pub fn with_files(files: &ThemeFiles) -> Result<Self, ThemeError> {
        let built_in =
            environment(&TEMPLATES, Escaping::All, Undefined::Lenient).map_err(ThemeError::new)?;
        let env = files
            .templates()
            .try_fold(built_in, |mut env, (name, source)| {
                env.add_template_owned(name, source.to_owned())
                    .map(|()| env)
            })
            .map_err(ThemeError::new)?;
        Ok(Self {
            env,
            catalog: Catalog::from_json(&BUNDLES, locale::FALLBACK).map_err(ThemeError::new)?,
            assets: Assets::built_in().replaced_by(files),
        })
    }
}

impl PageRenderer for Theme {
    fn render(
        &self,
        view: View<'_>,
        audience: Audience<'_>,
        nonce: &str,
    ) -> Result<String, ThemeError> {
        let messages = self.catalog.messages(audience.locale, audience.texts);
        let (name, page, action) = layout(view, &messages);
        let (links, token) = match view {
            View::Flow { links, token, .. } => (links, Some(token)),
            _ => (Links::default(), None),
        };
        let realm = audience.realm;
        let theme = audience.theme;
        self.env
            .get_template(name)
            .and_then(|template| {
                template.render(context! {
                    realm => context! {
                        name => realm.name.as_str(),
                        title => audience.name,
                        layout => theme.layout.as_str(),
                        remember_me => matches!(realm.sessions.remember_me, RememberMe::Enabled(_)),
                    },
                    locale => audience.locale.as_str(),
                    msg => messages,
                    page => Value::from(Serde(&page)),
                    action => action,
                    links => Value::from(Serde(&links)),
                    script => script_of(view),
                    assets => context! {
                        stylesheet => self.assets.url(audience.resources, asset::STYLESHEET),
                        webauthn => self.assets.url(audience.resources, asset::WEBAUTHN),
                        realm_stylesheet => RealmStyle::of(theme)
                            .map(|style| below(audience.resources, &style.path())),
                        logo => theme.logo.as_ref().map(|logo| {
                            below(audience.resources, &image_path(logo, ImageSlot::Logo))
                        }),
                    },
                    nonce => nonce,
                    token => token,
                })
            })
            .map_err(|err| ThemeError(Box::new(err)))
    }

    fn locales(&self) -> Vec<&str> {
        self.catalog.locales()
    }

    fn asset(&self, name: &str) -> Option<&Asset> {
        self.assets.get(name)
    }
}

/// The template of `view`, what it sees as `page`, and where its form posts to.
fn layout<'a>(
    view: View<'a>,
    messages: &StringMap,
) -> (&'static str, PageModel<'a>, Option<&'a str>) {
    match view {
        View::Flow { page, action, .. } => (
            template_of(page),
            PageModel::of(page, messages),
            Some(action),
        ),
        View::Info { message, link } => (
            template::INFO,
            PageModel::Info {
                message: message.key(),
                link: link.map(Url::as_str),
            },
            None,
        ),
        View::ConfirmLink { action, key } => (
            template::CONFIRM_LINK,
            PageModel::Confirm { key },
            Some(action),
        ),
        View::FormPost { action, fields } => (
            template::FORM_POST,
            PageModel::FormPost {
                action: action.as_str(),
                fields,
            },
            None,
        ),
        View::DeviceEntry { action, message } => (
            template::DEVICE,
            PageModel::Message {
                message: message.map(Message::key),
            },
            Some(action),
        ),
        View::DeviceApproved => (
            template::DEVICE_APPROVED,
            PageModel::Message { message: None },
            None,
        ),
        View::ConfirmLogout {
            action,
            confirmation,
        } => (
            template::LOGOUT_CONFIRM,
            PageModel::ConfirmLogout { confirmation },
            Some(action),
        ),
        View::FrontchannelLogout { urls, next } => (
            template::FRONTCHANNEL_LOGOUT,
            PageModel::FrontchannelLogout {
                urls: urls.iter().map(Url::as_str).collect(),
                redirect: match next {
                    Some(Next::Redirect(url)) => Some(url.as_str()),
                    Some(Next::Post { .. }) | None => None,
                },
                form: match next {
                    Some(Next::Post { action, fields }) => Some(FormModel {
                        action: action.as_str(),
                        fields,
                    }),
                    Some(Next::Redirect(_)) | None => None,
                },
            },
            None,
        ),
        View::LoggedOut => (
            template::LOGGED_OUT,
            PageModel::Message { message: None },
            None,
        ),
        View::Problem { key } => (template::ERROR, PageModel::Problem { message: key }, None),
        View::Error { message } => (
            template::ERROR,
            PageModel::Message {
                message: Some(message.key()),
            },
            None,
        ),
    }
}

/// The script a view's page embeds, if any.
fn script_of(view: View<'_>) -> &'static str {
    match view {
        View::FrontchannelLogout {
            next: Some(Next::Post { .. }),
            ..
        } => FRONTCHANNEL_LOGOUT_FORM_SCRIPT,
        View::FrontchannelLogout { .. } => FRONTCHANNEL_LOGOUT_SCRIPT,
        _ => FORM_POST_SCRIPT,
    }
}

fn template_of(page: &Page) -> &'static str {
    match page {
        Page::Login { .. } => template::LOGIN,
        Page::Username { .. } => template::USERNAME,
        Page::Password { .. } => template::PASSWORD,
        Page::Otp { .. } => template::OTP,
        Page::UpdatePassword { .. } => template::UPDATE_PASSWORD,
        Page::ConfigureTotp { .. } => template::CONFIGURE_TOTP,
        Page::Consent { .. } => template::CONSENT,
        Page::Terms => template::TERMS,
        Page::DeleteCredential { .. } => template::DELETE_CREDENTIAL,
        Page::DeleteAccount => template::DELETE_ACCOUNT,
        Page::UpdateProfile { .. } => template::UPDATE_PROFILE,
        Page::JoinOrganization { .. } => template::JOIN_ORGANIZATION,
        Page::SelectOrganization { .. } => template::SELECT_ORGANIZATION,
        Page::SelectAuthenticator { .. } => template::SELECT_AUTHENTICATOR,
        Page::UpdateEmail { .. } => template::UPDATE_EMAIL,
        Page::Register { .. } => template::REGISTER,
        Page::ResetCredentials { .. } => template::RESET_CREDENTIALS,
        Page::HumanCheck { .. } => template::HUMAN_CHECK,
        Page::EmailSent => template::EMAIL_SENT,
        Page::VerifyEmail { .. } => template::VERIFY_EMAIL,
        Page::ReviewProfile { .. } => template::REVIEW_PROFILE,
        Page::ConfirmLink { .. } => template::CONFIRM_LINK_IDP,
        Page::ConfirmCertificate { .. } => template::CONFIRM_CERTIFICATE,
        Page::LinkEmailSent { .. } => template::LINK_EMAIL_IDP,
        Page::SecurityKey { .. } | Page::Passkey { .. } => template::WEBAUTHN_AUTHENTICATE,
        Page::RegisterSecurityKey { .. } | Page::RegisterPasskey { .. } => {
            template::WEBAUTHN_REGISTER
        }
        Page::RecoveryCode { .. } => template::RECOVERY_CODE,
        Page::ConfigureRecoveryCodes { .. } => template::CONFIGURE_RECOVERY_CODES,
        _ => template::ERROR,
    }
}

impl fmt::Debug for Theme {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Theme")
            .field("locales", &self.catalog.locales())
            .finish_non_exhaustive()
    }
}
