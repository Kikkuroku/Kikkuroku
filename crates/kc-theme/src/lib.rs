mod fill;
mod model;
pub mod vocabulary;

use std::collections::BTreeMap;
use std::error::Error;
use std::fmt;

use kc_authn::{Message, Page};
use kc_model::realm::RememberMe;
use kc_model::{Locale, Realm, StringMap};
use minijinja::value::Serde;
use minijinja::{AutoEscape, Environment, Value, context};
use serde::Serialize;
use url::Url;

use crate::model::PageModel;
use crate::vocabulary::{filter, locale, template};

/// The only script of the built-in theme: submits the form post response. Pages that embed it
/// need `script-src` to allow [`FORM_POST_SCRIPT_HASH`].
pub const FORM_POST_SCRIPT: &str = "document.forms[0].submit()";

/// The CSP source expression of [`FORM_POST_SCRIPT`]'s SHA-256 hash.
pub const FORM_POST_SCRIPT_HASH: &str = "'sha256-ePniVEkSivX/c7XWBGafqh8tSpiRrKiqYeqbG7N1TOE='";

/// Follows the front-channel logout page's continue link once its iframes loaded. Pages that
/// embed it need `script-src` to allow [`FRONTCHANNEL_LOGOUT_SCRIPT_HASH`].
pub const FRONTCHANNEL_LOGOUT_SCRIPT: &str =
    "onload=function(){location.replace(document.links.next.href)}";

/// The CSP source expression of [`FRONTCHANNEL_LOGOUT_SCRIPT`]'s SHA-256 hash.
pub const FRONTCHANNEL_LOGOUT_SCRIPT_HASH: &str =
    "'sha256-UNpsYhwAOl06syYlOScn+8CXkYBKvohokdbMrOs1AUc='";
/// Runs WebAuthn ceremonies (`navigator.credentials`) for the security key, passkey and
/// passkey autofill pages; pages that embed it need `script-src` to allow
/// [`WEBAUTHN_SCRIPT_HASH`].
pub const WEBAUTHN_SCRIPT: &str = include_str!("../static/webauthn.js");

/// The CSP source expression of [`WEBAUTHN_SCRIPT`]'s SHA-256 hash.
pub const WEBAUTHN_SCRIPT_HASH: &str = "'sha256-QDYvev08bhFEPkv1V/XhuzeIQ0GGXYINeEfuoTSvx2E='";

/// A page the server shows in the browser.
#[derive(Debug, Clone, Copy)]
pub enum View<'a> {
    /// A page of the authentication flow or of a required action; its form posts to `action`.
    Flow {
        page: &'a Page,
        action: &'a str,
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
    /// Loads each client's front-channel logout URL in an iframe, then continues to
    /// `redirect`, or says the user is logged out.
    FrontchannelLogout {
        urls: &'a [Url],
        redirect: Option<&'a Url>,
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
    pub locale: &'a Locale,
    /// The realm's own texts for `locale`; they win over the theme's.
    pub texts: &'a StringMap,
}

/// Turns views into HTML.
pub trait PageRenderer: Send + Sync {
    fn render(&self, view: View<'_>, audience: Audience<'_>) -> Result<String, ThemeError>;

    /// Locales the renderer has texts for.
    fn locales(&self) -> Vec<&str>;

    /// The CSP source expression of the script `view` embeds, if it embeds one.
    fn script_hash(&self, view: View<'_>) -> Option<&'static str>;
}

/// The built-in theme: minijinja templates with HTML auto-escaping and JSON message bundles.
pub struct Theme {
    env: Environment<'static>,
    bundles: BTreeMap<&'static str, StringMap>,
}

#[derive(Debug)]
pub struct ThemeError(Box<dyn Error + Send + Sync>);

impl fmt::Display for ThemeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl Error for ThemeError {}

const TEMPLATES: [(&str, &str); 35] = [
    (
        template::REGISTER,
        include_str!("../templates/register.html"),
    ),
    (
        template::RESET_CREDENTIALS,
        include_str!("../templates/reset-credentials.html"),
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
        let env = TEMPLATES
            .iter()
            .try_fold(html_escaped(Environment::new()), |env, (name, source)| {
                with_template(env, name, source)
            })
            .map_err(|err| ThemeError(Box::new(err)))?;
        let bundles = BUNDLES
            .iter()
            .map(|(locale, json)| {
                serde_json::from_str(json)
                    .map(|bundle| (*locale, bundle))
                    .map_err(|err| ThemeError(Box::new(err)))
            })
            .collect::<Result<_, _>>()?;
        Ok(Self { env, bundles })
    }

    /// The fallback bundle overlaid with the bundle of `locale` and then the realm's texts.
    fn messages(&self, requested: &Locale, texts: &StringMap) -> StringMap {
        let bundle = |name: &str| self.bundles.get(name).into_iter().flatten();
        bundle(locale::FALLBACK)
            .chain(bundle(requested.as_str()))
            .map(|(key, value)| (key.clone(), value.clone()))
            .chain(texts.clone())
            .collect()
    }
}

/// `env` escaping every template as HTML and knowing the `fill` filter.
fn html_escaped(mut env: Environment<'static>) -> Environment<'static> {
    env.set_auto_escape_callback(|_| AutoEscape::Html);
    env.add_filter(filter::FILL, fill::filter);
    env
}

fn with_template(
    mut env: Environment<'static>,
    name: &'static str,
    source: &'static str,
) -> Result<Environment<'static>, minijinja::Error> {
    env.add_template(name, source).map(|()| env)
}

impl PageRenderer for Theme {
    fn render(&self, view: View<'_>, audience: Audience<'_>) -> Result<String, ThemeError> {
        let messages = self.messages(audience.locale, audience.texts);
        let (name, page, action) = layout(view, &messages);
        let links = match view {
            View::Flow { links, .. } => links,
            _ => Links::default(),
        };
        let realm = audience.realm;
        let title = realm
            .display_name
            .clone()
            .unwrap_or_else(|| realm.name.to_string());
        self.env
            .get_template(name)
            .and_then(|template| {
                template.render(context! {
                    realm => context! {
                        name => realm.name.as_str(),
                        title => title,
                        remember_me => matches!(realm.sessions.remember_me, RememberMe::Enabled(_)),
                    },
                    locale => audience.locale.as_str(),
                    msg => messages,
                    page => Value::from(Serde(&page)),
                    action => action,
                    links => Value::from(Serde(&links)),
                    script => script_of(view),
                    webauthn_script => WEBAUTHN_SCRIPT,
                })
            })
            .map_err(|err| ThemeError(Box::new(err)))
    }

    fn locales(&self) -> Vec<&str> {
        self.bundles.keys().copied().collect()
    }

    fn script_hash(&self, view: View<'_>) -> Option<&'static str> {
        match view {
            View::FormPost { .. } => Some(FORM_POST_SCRIPT_HASH),
            View::FrontchannelLogout { .. } => Some(FRONTCHANNEL_LOGOUT_SCRIPT_HASH),
            View::Flow { page, .. } if runs_webauthn(page) => Some(WEBAUTHN_SCRIPT_HASH),
            _ => None,
        }
    }
}

fn runs_webauthn(page: &Page) -> bool {
    matches!(
        page,
        Page::SecurityKey { .. }
            | Page::Passkey { .. }
            | Page::RegisterSecurityKey { .. }
            | Page::RegisterPasskey { .. }
            | Page::Login {
                passkey: Some(_),
                ..
            }
            | Page::Username {
                passkey: Some(_),
                ..
            }
    )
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
        View::FrontchannelLogout { urls, redirect } => (
            template::FRONTCHANNEL_LOGOUT,
            PageModel::FrontchannelLogout {
                urls: urls.iter().map(Url::as_str).collect(),
                redirect: redirect.map(Url::as_str),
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
        Page::Register { .. } => template::REGISTER,
        Page::ResetCredentials { .. } => template::RESET_CREDENTIALS,
        Page::EmailSent => template::EMAIL_SENT,
        Page::VerifyEmail { .. } => template::VERIFY_EMAIL,
        Page::ReviewProfile { .. } => template::REVIEW_PROFILE,
        Page::ConfirmLink { .. } => template::CONFIRM_LINK_IDP,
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
            .field("locales", &self.bundles.keys().collect::<Vec<_>>())
            .finish_non_exhaustive()
    }
}
