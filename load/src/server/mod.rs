//! The server under test: what it is seeded with, where its endpoints are and how a user signs
//! in without a browser. `KC_LOAD_SERVER` picks it: `kikkuroku` (the default) or `keycloak`.

mod keycloak;
mod kikkuroku;

use std::env;
use std::fmt;

use async_trait::async_trait;
use goose::prelude::*;
use serde_json::Value;

use crate::http::Session;
use crate::mix::Mix;
use crate::vocabulary::{APP, REDIRECT_URI, param};

pub use keycloak::Keycloak;
pub use kikkuroku::Kikkuroku;

const SERVER: &str = "KC_LOAD_SERVER";
const KIKKUROKU: &str = "kikkuroku";
const KEYCLOAK: &str = "keycloak";

#[async_trait]
pub trait Server: fmt::Debug + Send + Sync {
    /// The file `kc-load-seed` writes for the tenant `index` of `mix`.
    fn seed(&self, mix: Mix, index: usize) -> Value;

    /// The name of the seed file of `tenant`.
    fn seed_file(&self, tenant: &str) -> String;

    /// The path of `below` in the realm the users of `tenant` sign in to.
    fn realm_path(&self, tenant: &str, below: &str) -> String;

    /// The admin API's search for users matching `search` in that realm.
    fn user_search(&self, tenant: &str, search: &str) -> String;

    /// Signs the session's user in to the public client with the PKCE `challenge`; the
    /// authorization code.
    async fn authorization_code(
        &self,
        user: &mut GooseUser,
        session: &Session,
        challenge: &str,
    ) -> Result<String, Box<TransactionError>>;
}

/// The server `KC_LOAD_SERVER` names.
pub fn from_env() -> Result<&'static dyn Server, String> {
    static KIKKUROKU_SERVER: Kikkuroku = Kikkuroku;
    static KEYCLOAK_SERVER: Keycloak = Keycloak;
    match env::var(SERVER).as_deref() {
        Err(_) | Ok(KIKKUROKU) => Ok(&KIKKUROKU_SERVER),
        Ok(KEYCLOAK) => Ok(&KEYCLOAK_SERVER),
        Ok(other) => Err(format!(
            "{SERVER}={other}: expected {KIKKUROKU} or {KEYCLOAK}"
        )),
    }
}

/// The parameters of the public client's authorization request with the PKCE `challenge`.
fn authorization_request(challenge: &str) -> [(&'static str, &str); 6] {
    [
        (param::CLIENT_ID, APP),
        (param::RESPONSE_TYPE, param::CODE),
        (param::REDIRECT_URI, REDIRECT_URI),
        (param::SCOPE, param::OPENID),
        (param::CODE_CHALLENGE, challenge),
        (param::CODE_CHALLENGE_METHOD, param::S256),
    ]
}
