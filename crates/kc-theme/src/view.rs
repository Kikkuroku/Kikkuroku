use kc_authn::{Message, Page};
use serde::Serialize;
use url::Url;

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
    /// Asks whether to open an action link in this browser, naming the account (`username`)
    /// and the e-mail address it acts on; the answer posts `key` to `action`.
    ConfirmLink {
        action: &'a str,
        key: &'a str,
        username: &'a str,
        address: Option<&'a str>,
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
