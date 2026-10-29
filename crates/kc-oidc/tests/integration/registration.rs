use std::num::NonZeroU32;

use chrono::Utc;
use kc_core::{default_keys, provision_tenant};
use kc_crypto::generate_secret;
use kc_model::vocabulary::scope;
use kc_model::{
    ClientAuthentication, ClientInitialAccess, ClientInitialAccessId, GrantType,
    InitialAccessToken, Realm, RealmId, ScopeBinding, Tenant, TenantId,
};
use kc_oidc::registration::{
    ClientInformation, ClientMetadata, Registered, admitted, authorized, register, unregister,
    update,
};
use kc_oidc::vocabulary::metadata;
use kc_oidc::{OAuthResult, Reason};
use kc_storage::{Store, TenantTransaction};
use kc_storage_memory::MemoryStore;
use serde_json::json;

const REDIRECT_URI: &str = "https://app.example/callback";
const FRAGMENT_URI: &str = "https://app.example/callback#section";
const CLIENT_NAME: &str = "Reports";
const RENAMED: &str = "Quarterly reports";
const UNKNOWN: &str = "unknown";
const IMPLICIT: &str = "token";
const MANAGED_AT: &str = "https://idp.example/realms/main/clients-registrations/openid-connect/";

struct Fixture {
    store: MemoryStore,
    tenant: Tenant,
    realm: Realm,
}

impl Fixture {
    async fn new() -> Self {
        let store = MemoryStore::new();
        let now = Utc::now();
        let tenant = Tenant::new(TenantId::generate(), "acme".parse().unwrap(), now);
        let realm_id = RealmId::generate();
        let keys = default_keys(tenant.context().realm(realm_id), now)
            .await
            .unwrap();
        let (tenant, realm) =
            provision_tenant(&store, tenant, realm_id, "main".parse().unwrap(), keys)
                .await
                .unwrap();
        Self {
            store,
            tenant,
            realm,
        }
    }

    async fn within<T>(&self, f: impl AsyncFnOnce(&dyn TenantTransaction) -> T) -> T {
        let tx = self.store.begin(self.tenant.context()).await.unwrap();
        let done = f(tx.as_ref()).await;
        tx.commit().await.unwrap();
        done
    }

    /// An initial access token allowing `count` registrations.
    async fn initial_access(&self, count: u32) -> String {
        let (secret, hash) = generate_secret().unwrap();
        let access = ClientInitialAccess::new(
            ClientInitialAccessId::generate(),
            self.realm.context(),
            hash,
            NonZeroU32::new(count).unwrap(),
            Utc::now(),
            None,
        );
        let id = access.id;
        self.within(async |tx| tx.client_initial_access().create(access).await)
            .await
            .unwrap();
        InitialAccessToken { id, secret }.to_string()
    }

    async fn register(
        &self,
        token: Option<&str>,
        metadata: ClientMetadata,
    ) -> OAuthResult<Registered> {
        let now = Utc::now();
        self.within(async |tx| {
            admitted(tx, &self.realm, token, now).await?;
            register(tx, &self.realm, metadata, now).await
        })
        .await
    }

    async fn registered(&self, metadata: ClientMetadata) -> Registered {
        let token = self.initial_access(1).await;
        self.register(Some(&token), metadata).await.unwrap()
    }

    async fn information(&self, registered: &Registered) -> ClientInformation {
        let scopes = self
            .within(async |tx| tx.client_scopes().list(self.realm.context()).await)
            .await
            .unwrap();
        ClientInformation::of(registered, &scopes, MANAGED_AT.to_owned())
    }

    async fn authorized(&self, registered: &Registered, token: &str) -> OAuthResult<Registered> {
        let client_id = registered.client.client_id.as_str();
        self.within(async |tx| authorized(tx, &self.realm, client_id, token).await)
            .await
    }

    async fn update(
        &self,
        registered: &Registered,
        metadata: ClientMetadata,
    ) -> OAuthResult<Registered> {
        let client = registered.client.clone();
        self.within(async |tx| update(tx, &self.realm, client, metadata, Utc::now()).await)
            .await
    }
}

fn web_app() -> ClientMetadata {
    ClientMetadata {
        redirect_uris: vec![REDIRECT_URI.to_owned()],
        client_name: Some(CLIENT_NAME.to_owned()),
        ..ClientMetadata::default()
    }
}

fn refused<T: std::fmt::Debug>(result: OAuthResult<T>) -> Reason {
    result.unwrap_err().reason().clone()
}

#[tokio::test]
async fn registrations_need_an_initial_access_token() {
    let f = Fixture::new().await;
    assert_eq!(
        refused(f.register(None, web_app()).await),
        Reason::AnonymousRegistration
    );
    assert_eq!(
        refused(f.register(Some(UNKNOWN), web_app()).await),
        Reason::InvalidInitialAccessToken
    );

    let token = f.initial_access(1).await;
    let registered = f.register(Some(&token), web_app()).await.unwrap();
    assert_eq!(
        refused(f.register(Some(&token), web_app()).await),
        Reason::InvalidInitialAccessToken
    );

    let client = &registered.client;
    assert_eq!(client.name.as_deref(), Some(CLIENT_NAME));
    assert!(matches!(
        client.authentication,
        ClientAuthentication::ClientSecret(_)
    ));
    assert_eq!(
        client.oidc().unwrap().grant_types,
        [GrantType::AuthorizationCode, GrantType::RefreshToken].into()
    );
    assert_eq!(client.client_scopes, f.realm.defaults.client_scopes);

    let information = f.information(&registered).await;
    assert_eq!(information.client_id, client.client_id.as_str());
    assert!(information.client_secret.is_some());
    assert_eq!(information.client_secret_expires_at, Some(0));
    assert_eq!(
        information.token_endpoint_auth_method,
        metadata::AUTH_METHOD_CLIENT_SECRET_BASIC
    );
    assert_eq!(information.response_types, [metadata::RESPONSE_TYPE_CODE]);
    assert_eq!(information.redirect_uris, [REDIRECT_URI]);
}

#[tokio::test]
async fn registration_access_tokens_rotate_on_updates() {
    let f = Fixture::new().await;
    let registered = f.registered(web_app()).await;
    let first = registered.token.to_string();

    let read = f.authorized(&registered, &first).await.unwrap();
    assert_eq!(read.client.name.as_deref(), Some(CLIENT_NAME));
    assert!(read.secret.is_none());
    let information = f.information(&read).await;
    assert!(information.client_secret.is_none());
    assert_eq!(information.registration_access_token, first);

    let other = f.registered(web_app()).await;
    assert_eq!(
        refused(f.authorized(&other, &first).await),
        Reason::InvalidRegistrationToken
    );

    let updated = f
        .update(
            &read,
            ClientMetadata {
                client_id: Some(read.client.client_id.to_string()),
                ..web_app()
            },
        )
        .await
        .unwrap();
    assert!(updated.secret.is_none());
    let second = updated.token.to_string();
    assert_ne!(second, first);
    assert_eq!(
        refused(f.authorized(&registered, &first).await),
        Reason::InvalidRegistrationToken
    );
    assert!(f.authorized(&updated, &second).await.is_ok());
}

#[tokio::test]
async fn updates_replace_the_metadata() {
    let f = Fixture::new().await;
    let registered = f.registered(web_app()).await;
    let client_id = registered.client.client_id.to_string();

    assert!(matches!(
        refused(f.update(&registered, web_app()).await),
        Reason::InvalidClientMetadata(_)
    ));

    let public = f
        .update(
            &registered,
            ClientMetadata {
                client_id: Some(client_id.clone()),
                client_name: Some(RENAMED.to_owned()),
                token_endpoint_auth_method: Some(metadata::AUTH_METHOD_NONE.to_owned()),
                scope: Some(scope::PHONE.to_owned()),
                ..web_app()
            },
        )
        .await
        .unwrap();
    assert_eq!(public.client.name.as_deref(), Some(RENAMED));
    assert_eq!(public.client.authentication, ClientAuthentication::None);
    assert!(public.secret.is_none());
    let information = f.information(&public).await;
    assert_eq!(information.scope, scope::PHONE);
    assert_eq!(
        information.token_endpoint_auth_method,
        metadata::AUTH_METHOD_NONE
    );
    assert_eq!(
        public
            .client
            .scopes_bound_as(ScopeBinding::Optional)
            .count(),
        1
    );

    let confidential = f
        .update(
            &public,
            ClientMetadata {
                client_id: Some(client_id),
                ..web_app()
            },
        )
        .await
        .unwrap();
    assert!(confidential.secret.is_some());
    assert!(matches!(
        confidential.client.authentication,
        ClientAuthentication::ClientSecret(_)
    ));
}

#[tokio::test]
async fn unregistered_clients_are_gone() {
    let f = Fixture::new().await;
    let registered = f.registered(web_app()).await;
    let token = registered.token.to_string();
    let client = registered.client.clone();
    f.within(async |tx| unregister(tx, &client).await)
        .await
        .unwrap();
    let gone = f
        .within(async |tx| tx.clients().get(f.realm.context(), client.id).await)
        .await
        .unwrap();
    assert!(gone.is_none());
    assert_eq!(
        refused(f.authorized(&registered, &token).await),
        Reason::InvalidRegistrationToken
    );
}

#[tokio::test]
async fn client_credentials_registrations_get_a_service_account() {
    let f = Fixture::new().await;
    let registered = f
        .registered(ClientMetadata {
            grant_types: Some(vec![GrantType::ClientCredentials.as_str().to_owned()]),
            ..ClientMetadata::default()
        })
        .await;
    let account = f
        .within(async |tx| {
            tx.users()
                .get_service_account(f.realm.context(), registered.client.id)
                .await
        })
        .await
        .unwrap();
    assert!(account.is_some());
    assert_eq!(
        f.information(&registered).await.response_types,
        Vec::<&str>::new()
    );
}

#[tokio::test]
async fn invalid_metadata_is_refused() {
    let f = Fixture::new().await;
    let refusals = [
        ClientMetadata {
            client_id: Some(CLIENT_NAME.to_owned()),
            ..web_app()
        },
        ClientMetadata {
            grant_types: Some(vec![UNKNOWN.to_owned()]),
            ..web_app()
        },
        ClientMetadata {
            response_types: Some(vec![IMPLICIT.to_owned()]),
            ..web_app()
        },
        ClientMetadata {
            scope: Some(UNKNOWN.to_owned()),
            ..web_app()
        },
        ClientMetadata {
            token_endpoint_auth_method: Some(metadata::AUTH_METHOD_PRIVATE_KEY_JWT.to_owned()),
            ..web_app()
        },
        ClientMetadata {
            token_endpoint_auth_method: Some(UNKNOWN.to_owned()),
            ..web_app()
        },
        ClientMetadata {
            client_uri: Some(UNKNOWN.to_owned()),
            ..web_app()
        },
    ];
    for metadata in refusals {
        let token = f.initial_access(1).await;
        let described = format!("{metadata:?}");
        assert!(
            matches!(
                refused(f.register(Some(&token), metadata).await),
                Reason::InvalidClientMetadata(_)
            ),
            "{described}"
        );
    }

    let redirects = [
        ClientMetadata::default(),
        ClientMetadata {
            redirect_uris: vec![FRAGMENT_URI.to_owned()],
            ..ClientMetadata::default()
        },
        ClientMetadata {
            redirect_uris: vec![UNKNOWN.to_owned()],
            ..ClientMetadata::default()
        },
    ];
    for metadata in redirects {
        let token = f.initial_access(1).await;
        let described = format!("{metadata:?}");
        assert!(
            matches!(
                refused(f.register(Some(&token), metadata).await),
                Reason::InvalidRedirectUri(_)
            ),
            "{described}"
        );
    }

    let token = f.initial_access(1).await;
    let keyed = f
        .register(
            Some(&token),
            ClientMetadata {
                token_endpoint_auth_method: Some(metadata::AUTH_METHOD_PRIVATE_KEY_JWT.to_owned()),
                jwks: Some(json!({"keys": []})),
                ..web_app()
            },
        )
        .await
        .unwrap();
    assert!(keyed.secret.is_none());
    assert_eq!(f.information(&keyed).await.jwks, Some(json!({"keys": []})));
}
