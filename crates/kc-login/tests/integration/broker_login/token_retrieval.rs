//! Clients retrieving the stored tokens of a user's identity provider.

use std::collections::BTreeSet;

use kc_broker::ProviderTokens;
use kc_broker::testkit::REFRESHED_SUFFIX;
use kc_crypto::hash_secret;
use kc_model::{
    Client, ClientAuthentication, ClientId, ClientSecret, FederatedIdentity, OidcSettings, Secret,
    StoredSecret, TimeDelta, Timestamp, User,
};
use kc_oidc::endpoint::{ActiveToken, EndpointContext};
use kc_oidc::{AccessToken, Claims, Issuer, MapperRegistry, OAuthResult, Reason};
use kc_storage::Store;

use super::{ALIAS, Fixture, ISSUER, JANE, JANE_EMAIL, complete, upstream_user};

const BACKEND: &str = "backend";
const UNLISTED: &str = "unlisted";
const BACKEND_SECRET: &str = "backend-secret";
const ACCESS_TOKEN_PREFIX: &str = "at.";
/// Lifetime of the tokens the test realm issues.
const LIFESPAN_SECS: i64 = 300;
/// A refresh token the fake provider does not know.
const UNKNOWN_REFRESH_TOKEN: &str = "revoked";

impl Fixture {
    /// The confidential client `client_id`, allowed to retrieve the tokens of `providers`.
    async fn confidential(&self, client_id: &str, providers: &[&str]) -> Client {
        let client = Client::new(
            ClientId::generate(),
            self.realm.context(),
            client_id.parse().unwrap(),
        )
        .with_oidc(OidcSettings {
            stored_token_providers: providers
                .iter()
                .map(|alias| alias.parse().unwrap())
                .collect(),
            ..OidcSettings::default()
        })
        .with_authentication(ClientAuthentication::ClientSecret(ClientSecret::new(
            StoredSecret {
                hash: hash_secret(BACKEND_SECRET),
                expires_at: None,
            },
        )));
        let tx = self.store.begin(self.tenant.context()).await.unwrap();
        let client = tx.clients().create(client).await.unwrap();
        tx.commit().await.unwrap();
        client
    }

    async fn spa(&self) -> Client {
        let tx = self.store.begin(self.tenant.context()).await.unwrap();
        let spa = tx
            .clients()
            .get_by_client_id(self.realm.context(), &"spa".parse().unwrap())
            .await
            .unwrap()
            .unwrap();
        tx.rollback().await.unwrap();
        spa
    }

    /// The user the provider's `subject` signed in as.
    async fn user_of(&self, subject: &str) -> User {
        let id = self.linked_user(subject).await.expect("a linked user");
        let tx = self.store.begin(self.tenant.context()).await.unwrap();
        let user = tx
            .users()
            .get(self.realm.context(), id)
            .await
            .unwrap()
            .unwrap();
        tx.rollback().await.unwrap();
        user
    }

    /// Changes the tokens the link of `subject` keeps.
    async fn change_stored_tokens(
        &self,
        subject: &str,
        change: impl FnOnce(ProviderTokens) -> ProviderTokens,
    ) {
        let tx = self.store.begin(self.tenant.context()).await.unwrap();
        let link = tx
            .federated_identities()
            .get_by_subject(self.realm.context(), &ALIAS.parse().unwrap(), subject)
            .await
            .unwrap()
            .unwrap();
        let tokens = ProviderTokens::from_stored(link.token.as_ref().unwrap()).unwrap();
        tx.federated_identities()
            .update(FederatedIdentity {
                token: Some(change(tokens).stored().unwrap()),
                ..link
            })
            .await
            .unwrap();
        tx.commit().await.unwrap();
    }

    /// The tokens of the provider `alias` that `client` retrieves with `token`; the
    /// transaction settles as the server settles it.
    async fn retrieve(
        &self,
        client: &Client,
        alias: &str,
        token: &ActiveToken,
    ) -> OAuthResult<ProviderTokens> {
        let tx = self.store.begin(self.tenant.context()).await.unwrap();
        let keys = self.keys().await;
        let registry = MapperRegistry::default();
        let ctx = EndpointContext {
            tx: tx.as_ref(),
            realm: &self.realm,
            issuer: Issuer {
                url: ISSUER,
                keys: &keys,
                now: Timestamp::now(),
            },
            registry: &registry,
        };
        let result = self
            .service
            .provider_tokens(&ctx, client, &alias.parse().unwrap(), token)
            .await;
        match &result {
            Err(err) if !err.keeps_writes() => tx.rollback().await.unwrap(),
            _ => tx.commit().await.unwrap(),
        }
        result
    }
}

/// An active token of `user` issued to `client` for `audience`.
fn token(user: User, client: &Client, audience: &[&str]) -> ActiveToken {
    let now = Timestamp::now();
    ActiveToken {
        claims: AccessToken {
            iss: ISSUER.to_owned(),
            aud: audience
                .iter()
                .map(|audience| (*audience).to_owned())
                .collect::<BTreeSet<_>>(),
            exp: (now + TimeDelta::seconds(LIFESPAN_SECS)).unix_seconds(),
            iat: now.unix_seconds(),
            jti: "jti-1".to_owned(),
            client_id: client.client_id.clone(),
            azp: None,
            typ: None,
            sid: None,
            scope: String::new(),
            act: None,
            may_act: None,
            cnf: None,
            authorization: None,
            claims: Claims::new(),
        },
        client: client.clone(),
        user,
        session: None,
    }
}

fn reason<T: std::fmt::Debug>(result: OAuthResult<T>) -> Reason {
    result.expect_err("a refusal").reason().clone()
}

/// A fixture whose provider stores tokens, with `subject` signed in through it.
async fn signed_in(subject: &str) -> Fixture {
    let f = Fixture::new(upstream_user(complete(subject, JANE, JANE_EMAIL)))
        .await
        .storing_tokens(true)
        .await;
    f.signs_in(subject).await;
    f
}

#[tokio::test]
async fn clients_retrieve_the_current_tokens_of_their_users() {
    let f = signed_in("u-30").await;
    let backend = f.confidential(BACKEND, &[ALIAS]).await;
    let user = f.user_of("u-30").await;
    let own = f
        .retrieve(&backend, ALIAS, &token(user.clone(), &backend, &[]))
        .await
        .unwrap();
    assert_eq!(
        own.access_token.expose(),
        [ACCESS_TOKEN_PREFIX, "u-30"].concat()
    );
    assert!(
        own.expires_in(Timestamp::now())
            .is_some_and(|seconds| seconds > 0)
    );
    let spa = f.spa().await;
    let meant_for = f
        .retrieve(&backend, ALIAS, &token(user, &spa, &[BACKEND]))
        .await
        .unwrap();
    assert_eq!(meant_for, own);
}

#[tokio::test]
async fn expired_tokens_are_refreshed_and_kept() {
    let f = signed_in("u-31").await;
    let login = f.stored_tokens("u-31").await.unwrap();
    f.change_stored_tokens("u-31", |tokens| ProviderTokens {
        expires_at: Some(Timestamp::now().unix_seconds() - 1),
        ..tokens
    })
    .await;
    let backend = f.confidential(BACKEND, &[ALIAS]).await;
    let retrieved = f
        .retrieve(
            &backend,
            ALIAS,
            &token(f.user_of("u-31").await, &backend, &[]),
        )
        .await
        .unwrap();
    assert_eq!(
        retrieved.access_token.expose(),
        [ACCESS_TOKEN_PREFIX, "u-31", REFRESHED_SUFFIX].concat()
    );
    assert_eq!(retrieved.refresh_token, login.refresh_token);
    assert_eq!(retrieved.id_token, login.id_token);
    assert_eq!(f.stored_tokens("u-31").await, Some(retrieved));
}

#[tokio::test]
async fn refused_refreshes_clear_the_stored_tokens() {
    let f = signed_in("u-32").await;
    f.change_stored_tokens("u-32", |tokens| ProviderTokens {
        expires_at: Some(Timestamp::now().unix_seconds() - 1),
        refresh_token: Some(Secret::new(UNKNOWN_REFRESH_TOKEN)),
        ..tokens
    })
    .await;
    let backend = f.confidential(BACKEND, &[ALIAS]).await;
    let user = f.user_of("u-32").await;
    assert_eq!(
        reason(
            f.retrieve(&backend, ALIAS, &token(user.clone(), &backend, &[]))
                .await
        ),
        Reason::ProviderTokenExpired
    );
    assert_eq!(f.stored_tokens("u-32").await, None);
    assert_eq!(
        reason(
            f.retrieve(&backend, ALIAS, &token(user, &backend, &[]))
                .await
        ),
        Reason::ProviderTokenExpired
    );
}

#[tokio::test]
async fn expired_tokens_without_a_refresh_token_stay_expired() {
    let f = signed_in("u-33").await;
    f.change_stored_tokens("u-33", |tokens| ProviderTokens {
        expires_at: Some(Timestamp::now().unix_seconds() + 2),
        refresh_token: None,
        ..tokens
    })
    .await;
    let backend = f.confidential(BACKEND, &[ALIAS]).await;
    assert_eq!(
        reason(
            f.retrieve(
                &backend,
                ALIAS,
                &token(f.user_of("u-33").await, &backend, &[])
            )
            .await
        ),
        Reason::ProviderTokenExpired
    );
    assert!(f.stored_tokens("u-33").await.is_some(), "not cleared");
}

#[tokio::test]
async fn retrieval_is_refused_unless_client_user_and_provider_qualify() {
    let f = signed_in("u-34").await;
    let user = f.user_of("u-34").await;
    let backend = f.confidential(BACKEND, &[ALIAS, "other"]).await;
    let spa = f.spa().await;
    let cases = [
        (
            &spa,
            ALIAS,
            token(user.clone(), &spa, &[]),
            Reason::PublicClientProviderTokens,
        ),
        (
            &backend,
            ALIAS,
            token(user.clone(), &spa, &[]),
            Reason::ClientOutsideAudience,
        ),
        (
            &backend,
            "other",
            token(user.clone(), &backend, &[]),
            Reason::UnknownIdentityProvider,
        ),
        (
            &backend,
            ALIAS,
            token(f.local_user("max", "max@corp.example").await, &backend, &[]),
            Reason::NotLinked,
        ),
    ];
    for (client, alias, token, expected) in cases {
        assert_eq!(reason(f.retrieve(client, alias, &token).await), expected);
    }
    let unlisted = f.confidential(UNLISTED, &[]).await;
    assert_eq!(
        reason(
            f.retrieve(&unlisted, ALIAS, &token(user.clone(), &unlisted, &[]))
                .await
        ),
        Reason::ProviderTokensNotAllowed
    );
    let f = f.storing_tokens(false).await;
    assert_eq!(
        reason(
            f.retrieve(&backend, ALIAS, &token(user, &backend, &[]))
                .await
        ),
        Reason::ProviderTokenExpired,
        "providers that stopped storing tokens hand out none"
    );
}
