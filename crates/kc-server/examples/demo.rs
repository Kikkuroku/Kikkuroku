//! A local playground: tenant `demo` with realm `main`, the public client `demo-app` for the demo
//! app in `examples/demo-app.py`, the user `jane`, and e-mails to Mailpit on `localhost:1025`.
//!
//! ```sh
//! cargo run -p kc-server --no-default-features --example demo
//! python3 crates/kc-server/examples/demo-app.py
//! ```

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::string_slice,
    clippy::arithmetic_side_effects,
    reason = "a development example stops at its first failure"
)]

use std::collections::BTreeSet;
use std::error::Error;

use chrono::Utc;
use kc_core::{default_keys, provision_tenant};
use kc_crypto::PasswordHashing;
use kc_model::realm::{LoginSettings, SmtpEncryption, SmtpSettings};
use kc_model::{
    Client, ClientId, Credential, CredentialData, CredentialId, Email, GrantType, OidcSettings,
    Realm, RealmId, Tenant, TenantId, User, UserId,
};
use kc_server::{AppState, OidcServices, ServerConfig, app, open_store};
use kc_storage::Store;
use tokio::net::TcpListener;
use url::Url;

type BoxError = Box<dyn Error + Send + Sync>;

const TENANT: &str = "demo";
const REALM: &str = "main";
const CLIENT: &str = "demo-app";
const CALLBACK: &str = "http://localhost:3100/callback";
const HOME: &str = "http://localhost:3100/";
const USERNAME: &str = "jane";
const EMAIL: &str = "jane@example.com";
const PASSWORD: &str = "Demo-Password-1";
const SMTP_HOST: &str = "localhost";
const SMTP_PORT: u16 = 1025;
const SENDER: &str = "noreply@keycloak-rs.local";
const SENDER_NAME: &str = "keycloak-rs demo";

#[tokio::main]
async fn main() -> Result<(), BoxError> {
    let config = ServerConfig::load()?;
    let store = open_store(&config.storage, config.cache).await?;
    seed(store.as_ref()).await?;
    let state = AppState::new(store, config.clone()).with_oidc(OidcServices::for_config(&config)?);
    let listener = TcpListener::bind(config.http.bind).await?;
    println!(
        "realm {}t/{TENANT}/realms/{REALM}, user {USERNAME} / {PASSWORD}",
        config.http.public_url
    );
    axum::serve(listener, app(state)).await?;
    Ok(())
}

async fn seed(store: &dyn Store) -> Result<(), BoxError> {
    let now = Utc::now();
    let tenant = Tenant::new(TenantId::generate(), TENANT.parse()?, now);
    let realm_id = RealmId::generate();
    let keys = default_keys(tenant.context().realm(realm_id), now).await?;
    let (tenant, realm) = provision_tenant(store, tenant, realm_id, REALM.parse()?, keys).await?;
    let tx = store.begin(tenant.context()).await?;
    let realm = tx.realms().update(playground(realm)?).await?;
    let client = realm.defaults.client_scopes.iter().fold(
        Client::new(ClientId::generate(), realm.context(), CLIENT.parse()?).with_oidc(
            OidcSettings {
                grant_types: [GrantType::AuthorizationCode, GrantType::RefreshToken].into(),
                redirect_uris: BTreeSet::from([Url::parse(CALLBACK)?]),
                post_logout_redirect_uris: BTreeSet::from([Url::parse(HOME)?]),
                ..OidcSettings::default()
            },
        ),
        |client, (id, binding)| client.with_scope(*id, *binding),
    );
    tx.clients().create(client).await?;
    let user = tx
        .users()
        .create(
            User::new(UserId::generate(), realm.context(), USERNAME.parse()?, now)
                .with_email(Email::parse(EMAIL)?, true),
        )
        .await?;
    let hash = tokio::task::spawn_blocking(|| PasswordHashing::default().hash(PASSWORD)).await??;
    tx.credentials()
        .create(Credential::new(
            CredentialId::generate(),
            realm.context(),
            user.id,
            CredentialData::Password(hash),
            now,
        ))
        .await?;
    tx.commit().await?;
    Ok(())
}

fn playground(realm: Realm) -> Result<Realm, BoxError> {
    Ok(Realm {
        login: LoginSettings {
            user_registration: true,
            verify_email: true,
            reset_password: true,
            ..realm.login
        },
        email: Some(SmtpSettings {
            host: SMTP_HOST.to_owned(),
            port: SMTP_PORT,
            encryption: SmtpEncryption::None,
            auth: None,
            from: Email::parse(SENDER)?,
            from_display_name: Some(SENDER_NAME.to_owned()),
            reply_to: None,
            envelope_from: None,
        }),
        ..realm
    })
}
