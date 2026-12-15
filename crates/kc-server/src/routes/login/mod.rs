mod authorize;
mod broker;
mod flow_links;
mod headless;
mod links;
mod page;
mod render;
mod respond;
mod site;
mod site_links;
mod steps;

use std::net::IpAddr;
use std::sync::Arc;

use kc_authn::Compensations;
use kc_crypto::KeyRing;
use kc_crypto::x509::Certificate;
use kc_login::Navigation;
use kc_model::{Locale, Organization, Quotas, Realm, Timestamp, UserAgent};

use super::cookies::CookieScope;

pub(crate) use self::authorize::{authorize_get, authorize_post, device};
pub(crate) use self::broker::{broker_endpoint, broker_endpoint_post, broker_login};
pub(crate) use self::headless::{headless_continue, headless_start};
pub(crate) use self::links::{action_token, action_token_confirmed};
pub(super) use self::page::{Texts, html, texts};
pub(super) use self::render::{page_headers, redirect};
pub(super) use self::respond::respond;
pub(crate) use self::steps::{authenticate, current, login_form, registration, reset_credentials};

pub(super) mod content {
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
    navigation: Navigation,
    /// What the login's steps did outside the request's transaction.
    compensations: Compensations,
}
