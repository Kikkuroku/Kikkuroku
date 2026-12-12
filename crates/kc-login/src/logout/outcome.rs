use kc_authn::Message;
use kc_core::Dispatch;
use kc_model::{Locale, Secret};
use kc_oidc::authorize::AuthorizationResponse;
use kc_oidc::logout::{LoggedOut, LogoutRequest, PostLogoutRedirect};
use url::Url;

use super::{BrowserIdentity, Logout, LogoutOutcome};

impl Logout {
    /// A logout a client reports finished: nothing ends here, and the browser keeps its
    /// session, whoever sent the report.
    pub fn acknowledged() -> Self {
        Self::answered(LoggedOut::default(), None, Vec::new(), Vec::new()).keeping_identity()
    }

    /// `self`, leaving the browser's identity cookie alone.
    #[must_use]
    pub(crate) fn keeping_identity(self) -> Self {
        match self.outcome {
            LogoutOutcome::LoggedOut {
                logged_out, then, ..
            } => Self {
                outcome: LogoutOutcome::LoggedOut {
                    logged_out,
                    then,
                    identity: BrowserIdentity::Kept,
                },
                ..self
            },
            outcome => Self { outcome, ..self },
        }
    }

    /// `self`, giving the browser `binding` as its binding secret when it is a new one.
    #[must_use]
    pub(crate) fn with_binding(self, binding: Option<Secret>) -> Self {
        Self { binding, ..self }
    }

    pub fn error(message: Message) -> Self {
        Self {
            outcome: LogoutOutcome::Error(message),
            ui_locales: Vec::new(),
            events: Vec::new(),
            binding: None,
        }
    }

    pub(super) fn ended(
        logged_out: LoggedOut,
        request: LogoutRequest,
        events: Vec<Dispatch>,
    ) -> Self {
        let redirect = request.redirect.as_ref().map(PostLogoutRedirect::location);
        Self::going_on(logged_out, redirect, request.ui_locales, events)
    }

    /// The logout that ended `logged_out` and goes on to `redirect`.
    pub(crate) fn going_on(
        logged_out: LoggedOut,
        redirect: Option<Url>,
        ui_locales: Vec<Locale>,
        events: Vec<Dispatch>,
    ) -> Self {
        Self::answered(
            logged_out,
            redirect.map(AuthorizationResponse::Redirect),
            ui_locales,
            events,
        )
    }

    /// The logout that ended `logged_out` and goes on as `then` says.
    pub(crate) fn answered(
        logged_out: LoggedOut,
        then: Option<AuthorizationResponse>,
        ui_locales: Vec<Locale>,
        events: Vec<Dispatch>,
    ) -> Self {
        Self {
            outcome: LogoutOutcome::LoggedOut {
                logged_out,
                then,
                identity: BrowserIdentity::Cleared,
            },
            ui_locales,
            events,
            binding: None,
        }
    }
}
