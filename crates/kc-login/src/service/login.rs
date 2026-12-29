use kc_authn::{Failure, Message, Page};
use kc_core::Dispatch;
use kc_model::{Alias, AuthenticationSessionId, Email, Locale, Secret, Username};
use kc_oidc::authorize::AuthorizationResponse;
use kc_oidc::logout::LoggedOut;
use url::Url;

use crate::flows::LoginFlow;
use crate::mail::{Mail, Outgoing};
use crate::step::{FormToken, Step};

use super::browser::{Cookies, Identity};

/// What the browser is shown next.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// Render `page`, the page `step` of `session`; its forms post the answer with `token`.
    Page {
        page: Page,
        session: AuthenticationSessionId,
        step: Step,
        token: FormToken,
    },
    /// Send the browser on: the client's authorization response, or a form to an identity
    /// provider.
    Respond(AuthorizationResponse),
    /// The request cannot go on.
    Error(Message),
    /// The flow failed; the failure names the text to show.
    Failed(Failure),
    /// The user signed in on this browser to approve a device, which can now get its tokens.
    DeviceApproved,
    /// Tell the user `message`; `link` leads back to the application.
    Info { message: Message, link: Option<Url> },
    /// Ask whether to open the action link carrying `key` in this browser, naming the account
    /// (`username`) and the e-mail address it acts on; the answer posts `key` back.
    Confirm {
        key: String,
        username: Username,
        address: Option<Email>,
    },
    /// Send the browser to an identity provider to sign in there, or to the client an
    /// impersonation link leads to.
    Redirect(Url),
}

#[derive(Debug)]
pub struct Login {
    pub outcome: Outcome,
    pub cookies: Cookies,
    /// Events stored with the login; send them after the transaction committed.
    pub events: Vec<Dispatch>,
    /// E-mails to send after the transaction committed.
    pub mails: Vec<Mail>,
    /// The page shows the action the client asked for (`kc_action`), which the user may
    /// cancel.
    pub cancellable: bool,
    /// The page knows the user and offers to start the login over, e.g. as someone else.
    pub restartable: bool,
    /// The page shows one of several ways to authenticate and offers the others
    /// (`try_another_way`).
    pub another_way: bool,
    /// The locales the page prefers, most preferred first: the one the user picked during the
    /// login, their profile's, then those the client asked for (`ui_locales`).
    pub locales: Vec<Locale>,
    /// The flow the page belongs to.
    pub flow: Option<LoginFlow>,
    /// The organization the page's login is for: the one identity-first login found, else the
    /// one the authorization request names.
    pub organization: Option<Alias>,
    /// Sessions the login ended, e.g. to keep within a session limit; tell their clients once
    /// the transaction committed.
    pub logged_out: LoggedOut,
}

impl Login {
    /// The request cannot go on; nothing else happens.
    pub fn error(message: Message) -> Self {
        Self::shown(Outcome::Error(message))
    }

    /// A page sending the browser on with `response`.
    pub fn sending(response: AuthorizationResponse) -> Self {
        Self::shown(Outcome::Respond(response))
    }

    pub(crate) fn shown(outcome: Outcome) -> Self {
        Self {
            outcome,
            cookies: Cookies::default(),
            events: Vec::new(),
            mails: Vec::new(),
            cancellable: false,
            restartable: false,
            another_way: false,
            locales: Vec::new(),
            flow: None,
            organization: None,
            logged_out: LoggedOut::default(),
        }
    }

    /// The login whose page offers the other ways to authenticate when `another_way`.
    #[must_use]
    pub(super) fn offering_another_way(self, another_way: bool) -> Self {
        Self {
            another_way,
            ..self
        }
    }

    #[must_use]
    pub(crate) fn with_logged_out(self, logged_out: LoggedOut) -> Self {
        Self {
            logged_out: self.logged_out.and(logged_out),
            ..self
        }
    }

    #[must_use]
    pub(crate) fn with_event(self, event: Option<Dispatch>) -> Self {
        self.with_events(event)
    }

    #[must_use]
    pub(crate) fn with_events(self, events: impl IntoIterator<Item = Dispatch>) -> Self {
        Self {
            events: self.events.into_iter().chain(events).collect(),
            ..self
        }
    }

    #[must_use]
    pub(super) fn with_outgoing(self, outgoing: Vec<Outgoing>) -> Self {
        let (mails, events): (Vec<_>, Vec<_>) = outgoing
            .into_iter()
            .map(|outgoing| (outgoing.mail, outgoing.event))
            .unzip();
        Self {
            events: self.events.into_iter().chain(events).collect(),
            mails: self.mails.into_iter().chain(mails).collect(),
            ..self
        }
    }

    #[must_use]
    pub(super) fn with_restart(self, (value, expires_at): (String, kc_model::Timestamp)) -> Self {
        Self {
            cookies: Cookies {
                restart: Some(Identity {
                    value,
                    expires_at,
                    persistent: true,
                }),
                ..self.cookies
            },
            ..self
        }
    }

    #[must_use]
    pub(crate) fn with_binding(self, binding: Option<Secret>) -> Self {
        Self {
            cookies: Cookies {
                binding: binding.or(self.cookies.binding),
                ..self.cookies
            },
            ..self
        }
    }
}
