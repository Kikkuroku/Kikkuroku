use std::fmt;
use std::net::IpAddr;

use kc_core::{redeem, service_account, within_quota};
use kc_crypto::{generate_secret, verify_secret};
use kc_model::realm::{RegistrationPolicy, UpdaterContext};
use kc_model::{
    Client, ClientId, ClientIdentifier, ClientRegistration, GrantType, InitialAccessToken, Quota,
    Quotas, Realm, RealmScoped, RegistrationAccessToken, RegistrationAuth, Timestamp, UserId,
};
use kc_storage::TenantTransaction;

use super::policy::{Action, PolicyRequest};
use super::{ClientMetadata, HostResolver, Registered, policy, registration_auth};
use crate::client_policy::{self, Setup};
use crate::error::{OAuthError, OAuthResult, Reason};
use crate::vocabulary::registration as refusal;

/// The registration endpoint's work for one request.
#[derive(Clone, Copy)]
pub struct Registrar<'a> {
    pub tx: &'a dyn TenantTransaction,
    pub realm: &'a Realm,
    /// The address the request came from.
    pub sender: Option<IpAddr>,
    pub resolver: &'a dyn HostResolver,
    /// What the tenant may hold; registrations beyond its client quota are refused.
    pub quotas: Quotas,
}

impl Registrar<'_> {
    /// How a registration request with `bearer` is authorized: anonymous without a token, or
    /// authenticated by a valid initial access token, of which it uses up one registration.
    pub async fn admitted(
        &self,
        bearer: Option<&str>,
        now: Timestamp,
    ) -> OAuthResult<RegistrationAuth> {
        let Some(bearer) = bearer else {
            return Ok(RegistrationAuth::Anonymous);
        };
        let token = InitialAccessToken::parse(bearer).ok_or(Reason::InvalidInitialAccessToken)?;
        redeem(self.tx, self.realm.context(), &token, now)
            .await?
            .map(|_| RegistrationAuth::Authenticated)
            .ok_or_else(|| Reason::InvalidInitialAccessToken.into())
    }

    /// Registers a new client with `metadata` under the realm's policies for `auth`: the
    /// realm's default client scopes, a generated client id, a secret when it authenticates
    /// with one, and a service account when it uses the client credentials grant.
    pub async fn register(
        &self,
        auth: RegistrationAuth,
        metadata: ClientMetadata,
        now: Timestamp,
    ) -> OAuthResult<Registered> {
        if metadata.client_id.is_some() {
            return Err(
                Reason::InvalidClientMetadata(refusal::CLIENT_ID_ASSIGNED.to_owned()).into(),
            );
        }
        Box::pin(within_quota(self.tx, self.quotas, Quota::Clients, 1))
            .await?
            .map_err(|_| Reason::RegistrationRefused(refusal::QUOTA_REACHED.to_owned()))?;
        let id = ClientId::generate();
        let client_id = ClientIdentifier::parse(&id.to_string()).map_err(|_| Reason::Internal)?;
        let base = self.realm.defaults.client_scopes.iter().fold(
            Client::new(id, self.realm.context(), client_id),
            |client, (scope, binding)| client.with_scope(*scope, *binding),
        );
        let scopes = self.tx.client_scopes().list(self.realm.context()).await?;
        let (secret, fresh_secret) = generate_secret()?;
        let client = metadata.applied(base, &scopes, &fresh_secret)?;
        let policies = self.realm.client_registration.of(auth);
        policy::check(policies, &self.request(Action::Register(&client))).await?;
        let context = match auth {
            RegistrationAuth::Anonymous => UpdaterContext::Anonymous,
            RegistrationAuth::Authenticated => UpdaterContext::InitialAccessToken,
        };
        let client = client_policy::configured(
            self.tx,
            self.realm,
            policy::registered(policies, client),
            Setup {
                context,
                now,
                fresh_secret: &fresh_secret,
            },
        )
        .await?;
        let (client, token) = with_new_token(client, auth)?;
        let client = self.tx.clients().create(client).await?;
        ensure_service_account(self.tx, self.realm, &client, now).await?;
        Ok(Registered {
            secret: client
                .authentication
                .uses_secret(&fresh_secret)
                .then_some(secret),
            client,
            token,
        })
    }

    /// The enabled client of the realm whose `client_id` the request addresses, with `bearer`
    /// as its registration access token.
    pub async fn authorized(&self, client_id: &str, bearer: &str) -> OAuthResult<Registered> {
        let refused = || OAuthError::from(Reason::InvalidRegistrationToken);
        let token = RegistrationAccessToken::parse(bearer).ok_or_else(refused)?;
        let client = self
            .tx
            .clients()
            .get(self.realm.context(), token.client)
            .await?
            .filter(|client| client.enabled && client.client_id == client_id)
            .filter(|client| {
                client.registration.as_ref().is_some_and(|registration| {
                    verify_secret(&registration.token, token.secret.expose())
                })
            })
            .ok_or_else(refused)?;
        Ok(Registered {
            client,
            secret: None,
            token,
        })
    }

    /// `registered` as RFC 7592 reads it, when its policies let the request see it.
    pub async fn read(&self, registered: Registered) -> OAuthResult<Registered> {
        let policies = self.policies(&registered.client);
        policy::check(policies, &self.request(Action::View)).await?;
        Ok(registered)
    }

    /// `registered` with `metadata` in place of its registered metadata and a new registration
    /// access token; a client that now authenticates with a secret it did not have, or whose
    /// secret the realm's policies renew, gets a new one.
    pub async fn update(
        &self,
        registered: Registered,
        metadata: ClientMetadata,
        now: Timestamp,
    ) -> OAuthResult<Registered> {
        let before = registered.client;
        if metadata.client_id.as_deref() != Some(before.client_id.as_str()) {
            return Err(
                Reason::InvalidClientMetadata(refusal::CLIENT_ID_MISMATCH.to_owned()).into(),
            );
        }
        let scopes = self.tx.client_scopes().list(self.realm.context()).await?;
        let (secret, fresh_secret) = generate_secret()?;
        let after = metadata.applied(before.clone(), &scopes, &fresh_secret)?;
        let action = Action::Update {
            before: &before,
            after: &after,
        };
        policy::check(self.policies(&before), &self.request(action)).await?;
        let after = client_policy::configured(
            self.tx,
            self.realm,
            after,
            Setup {
                context: UpdaterContext::RegistrationAccessToken,
                now,
                fresh_secret: &fresh_secret,
            },
        )
        .await?;
        let auth = registration_auth(&before);
        let (client, token) = with_new_token(after, auth)?;
        let client = self.tx.clients().update(client).await?;
        ensure_service_account(self.tx, self.realm, &client, now).await?;
        Ok(Registered {
            secret: client
                .authentication
                .uses_secret(&fresh_secret)
                .then_some(secret),
            client,
            token,
        })
    }

    /// Removes `registered` (RFC 7592 section 2.3), when its policies let the request.
    pub async fn unregister(&self, registered: &Registered) -> OAuthResult<()> {
        let client = &registered.client;
        policy::check(self.policies(client), &self.request(Action::Delete)).await?;
        self.tx
            .clients()
            .delete(client.realm_context(), client.id)
            .await?;
        Ok(())
    }

    fn policies(&self, client: &Client) -> &[RegistrationPolicy] {
        self.realm.client_registration.of(registration_auth(client))
    }

    fn request<'b>(&'b self, action: Action<'b>) -> PolicyRequest<'b> {
        PolicyRequest {
            tx: self.tx,
            realm: self.realm,
            sender: self.sender,
            resolver: self.resolver,
            action,
        }
    }
}

impl fmt::Debug for Registrar<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Registrar")
            .field("realm", &self.realm.name)
            .field("sender", &self.sender)
            .finish_non_exhaustive()
    }
}

fn with_new_token(
    client: Client,
    auth: RegistrationAuth,
) -> OAuthResult<(Client, RegistrationAccessToken)> {
    let (secret, hash) = generate_secret()?;
    let token = RegistrationAccessToken {
        client: client.id,
        secret,
    };
    Ok((
        Client {
            registration: Some(ClientRegistration { token: hash, auth }),
            ..client
        },
        token,
    ))
}

async fn ensure_service_account(
    tx: &dyn TenantTransaction,
    realm: &Realm,
    client: &Client,
    now: Timestamp,
) -> OAuthResult<()> {
    let wanted = client
        .oidc()
        .is_some_and(|oidc| oidc.grant_types.contains(&GrantType::ClientCredentials));
    if !wanted
        || tx
            .users()
            .get_service_account(realm.context(), client.id)
            .await?
            .is_some()
    {
        return Ok(());
    }
    let account = service_account(realm.context(), client, UserId::generate(), now)
        .map_err(|err| Reason::InvalidClientMetadata(err.to_string()))?;
    tx.users().create(account).await?;
    Ok(())
}
