#![cfg_attr(
    test,
    allow(clippy::arithmetic_side_effects, reason = "tests fail by panicking")
)]

pub mod action;
mod brokering;
mod consent;
mod ending;
mod error;
mod flows;
pub mod headless;
mod identity;
mod invitation;
mod logout;
mod mail;
mod membership;
mod provider_tokens;
mod question;
mod restart;
pub mod saml;
mod service;
mod step;
mod upstream;
pub mod vocabulary;

pub use error::{LoginError, LoginErrorKind, LoginResult};
pub use flows::LoginFlow;
pub use identity::{SsoCookie, sso_session};
pub use logout::{BrowserIdentity, Logout, LogoutConfirmation, LogoutOutcome, SamlLogoutAsked};
pub use mail::{Mail, MailKind};
pub use restart::RestartToken;
pub use service::{Browser, Cookies, Identity, Login, LoginService, Navigation, Outcome};
pub use step::{FormToken, Posted, Step};
pub use upstream::{BackchannelLogout, BrokerLogoutState};
