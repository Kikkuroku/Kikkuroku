//! Dynamic client registration (RFC 7591) and its management protocol (RFC 7592).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use kc_core::{redeem, service_account};
use kc_crypto::{generate_secret, verify_secret};
use kc_model::{
    BackchannelLogout, Client, ClientAuthentication, ClientId, ClientIdentifier, ClientScope,
    ClientScopeId, ClientSecret, GrantType, InitialAccessToken, JwksSource, OidcSettings, REDACTED,
    Realm, RealmScoped, RegistrationAccessToken, ScopeBinding, Secret, StoredSecret, Timestamp,
    UserId,
};
use kc_storage::TenantTransaction;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use url::Url;

use crate::error::{OAuthError, OAuthResult, Reason};
use crate::vocabulary::{metadata, registration as refusal};
use kc_model::vocabulary::separator::SPACE_DELIMITED;

/// Client metadata a client registers with (RFC 7591 section 2, OpenID Connect Dynamic Client
/// Registration 1.0 section 2). Unknown members are ignored.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default)]
pub struct ClientMetadata {
    /// Assigned by the server; an update repeats it (RFC 7592 section 2.2).
    pub client_id: Option<String>,
    pub redirect_uris: Vec<String>,
    /// `client_secret_basic` when absent.
    pub token_endpoint_auth_method: Option<String>,
    /// The authorization code and refresh token grants when absent.
    pub grant_types: Option<Vec<String>>,
    pub response_types: Option<Vec<String>>,
    pub client_name: Option<String>,
    pub client_uri: Option<String>,
    /// The client scopes the client may request besides its default ones.
    pub scope: Option<String>,
    pub jwks_uri: Option<String>,
    pub jwks: Option<Value>,
    pub post_logout_redirect_uris: Vec<String>,
    pub frontchannel_logout_uri: Option<String>,
    pub backchannel_logout_uri: Option<String>,
    pub require_pushed_authorization_requests: bool,
}

/// What the server registered for a client (RFC 7591 section 3.2.1, RFC 7592 section 3), with
/// a new registration access token. `Debug` redacts the secret and the token.
#[derive(Clone, PartialEq, Eq, Serialize)]
pub struct ClientInformation {
    pub client_id: String,
    /// Only when a secret was issued by this request.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_secret: Option<String>,
    /// `0` with a secret: it does not expire.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_secret_expires_at: Option<i64>,
    pub registration_access_token: String,
    pub registration_client_uri: String,
    pub redirect_uris: Vec<String>,
    pub token_endpoint_auth_method: &'static str,
    pub grant_types: Vec<&'static str>,
    pub response_types: Vec<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_uri: Option<String>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub scope: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub jwks_uri: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub jwks: Option<Value>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub post_logout_redirect_uris: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub frontchannel_logout_uri: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub backchannel_logout_uri: Option<String>,
    pub require_pushed_authorization_requests: bool,
}

impl fmt::Debug for ClientInformation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientInformation")
            .field("client_id", &self.client_id)
            .field(
                "client_secret",
                &self.client_secret.as_ref().map(|_| REDACTED),
            )
            .field("registration_access_token", &REDACTED)
            .field("registration_client_uri", &self.registration_client_uri)
            .finish_non_exhaustive()
    }
}

/// A client after a registration request, with what is handed out once.
#[derive(Debug, Clone)]
pub struct Registered {
    pub client: Client,
    /// A secret issued by this request.
    pub secret: Option<Secret>,
    pub token: RegistrationAccessToken,
}

/// Lets a registration in: the request has to carry a valid initial access token, of which it
/// uses up one registration.
pub async fn admitted(
    tx: &dyn TenantTransaction,
    realm: &Realm,
    bearer: Option<&str>,
    now: Timestamp,
) -> OAuthResult<()> {
    let token = bearer.ok_or(Reason::AnonymousRegistration)?;
    let token = InitialAccessToken::parse(token).ok_or(Reason::InvalidInitialAccessToken)?;
    redeem(tx, realm.context(), &token, now)
        .await?
        .map(drop)
        .ok_or_else(|| Reason::InvalidInitialAccessToken.into())
}

/// Registers a new client of `realm` with `metadata`: the realm's default client scopes, a
/// generated client id, a secret when it authenticates with one, and a service account when it
/// uses the client credentials grant.
pub async fn register(
    tx: &dyn TenantTransaction,
    realm: &Realm,
    metadata: ClientMetadata,
    now: Timestamp,
) -> OAuthResult<Registered> {
    if metadata.client_id.is_some() {
        return Err(Reason::InvalidClientMetadata(refusal::CLIENT_ID_ASSIGNED.to_owned()).into());
    }
    let id = ClientId::generate();
    let client_id = ClientIdentifier::parse(&id.to_string()).map_err(|_| Reason::Internal)?;
    let base = realm.defaults.client_scopes.iter().fold(
        Client::new(id, realm.context(), client_id),
        |client, (scope, binding)| client.with_scope(*scope, *binding),
    );
    let scopes = tx.client_scopes().list(realm.context()).await?;
    let (client, secret) = metadata.applied(base, &scopes)?;
    let (client, token) = with_new_token(client)?;
    let client = tx.clients().create(client).await?;
    ensure_service_account(tx, realm, &client, now).await?;
    Ok(Registered {
        client,
        secret,
        token,
    })
}

/// The client of `realm` whose `client_id` the request addresses, with `bearer` as its
/// registration access token.
pub async fn authorized(
    tx: &dyn TenantTransaction,
    realm: &Realm,
    client_id: &str,
    bearer: &str,
) -> OAuthResult<Registered> {
    let refused = || OAuthError::from(Reason::InvalidRegistrationToken);
    let token = RegistrationAccessToken::parse(bearer).ok_or_else(refused)?;
    let client = tx
        .clients()
        .get(realm.context(), token.client)
        .await?
        .filter(|client| client.client_id == client_id)
        .filter(|client| {
            client
                .registration_token
                .as_ref()
                .is_some_and(|hash| verify_secret(hash, token.secret.expose()))
        })
        .ok_or_else(refused)?;
    Ok(Registered {
        client,
        secret: None,
        token,
    })
}

/// `client` with `metadata` in place of its registered metadata; a client that now
/// authenticates with a secret it did not have gets a new one.
pub async fn update(
    tx: &dyn TenantTransaction,
    realm: &Realm,
    client: Client,
    metadata: ClientMetadata,
    now: Timestamp,
) -> OAuthResult<Registered> {
    if metadata.client_id.as_deref() != Some(client.client_id.as_str()) {
        return Err(Reason::InvalidClientMetadata(refusal::CLIENT_ID_MISMATCH.to_owned()).into());
    }
    let scopes = tx.client_scopes().list(realm.context()).await?;
    let (client, secret) = metadata.applied(client, &scopes)?;
    let (client, token) = with_new_token(client)?;
    let client = tx.clients().update(client).await?;
    ensure_service_account(tx, realm, &client, now).await?;
    Ok(Registered {
        client,
        secret,
        token,
    })
}

/// Removes `client` (RFC 7592 section 2.3).
pub async fn unregister(tx: &dyn TenantTransaction, client: &Client) -> OAuthResult<()> {
    tx.clients()
        .delete(client.realm_context(), client.id)
        .await?;
    Ok(())
}

impl ClientInformation {
    /// What `registered` holds, managed at `registration_client_uri`; `scopes` are the realm's
    /// client scopes.
    pub fn of(
        registered: &Registered,
        scopes: &[ClientScope],
        registration_client_uri: String,
    ) -> Self {
        let client = &registered.client;
        let oidc = client.oidc().cloned().unwrap_or_default();
        let names: BTreeMap<ClientScopeId, &str> = scopes
            .iter()
            .map(|scope| (scope.id, scope.name.as_str()))
            .collect();
        let optional: Vec<&str> = client
            .scopes_bound_as(ScopeBinding::Optional)
            .filter_map(|id| names.get(&id).copied())
            .collect();
        let (jwks_uri, jwks) = match &client.authentication {
            ClientAuthentication::PrivateKeyJwt(JwksSource::Url(url)) => {
                (Some(url.to_string()), None)
            }
            ClientAuthentication::PrivateKeyJwt(JwksSource::Inline(document)) => {
                (None, serde_json::from_str(document).ok())
            }
            ClientAuthentication::None | ClientAuthentication::ClientSecret(_) => (None, None),
        };
        Self {
            client_id: client.client_id.to_string(),
            client_secret: registered
                .secret
                .as_ref()
                .map(|secret| secret.expose().to_owned()),
            client_secret_expires_at: registered.secret.as_ref().map(|_| 0),
            registration_access_token: registered.token.to_string(),
            registration_client_uri,
            redirect_uris: oidc.redirect_uris.iter().map(Url::to_string).collect(),
            token_endpoint_auth_method: auth_method(&client.authentication),
            grant_types: oidc
                .grant_types
                .iter()
                .map(|grant| grant.as_str())
                .collect(),
            response_types: if oidc.grant_types.contains(&GrantType::AuthorizationCode) {
                vec![metadata::RESPONSE_TYPE_CODE]
            } else {
                Vec::new()
            },
            client_name: client.name.clone(),
            client_uri: client.home_url.as_ref().map(Url::to_string),
            scope: optional.join(SPACE_DELIMITED),
            jwks_uri,
            jwks,
            post_logout_redirect_uris: oidc
                .post_logout_redirect_uris
                .iter()
                .map(Url::to_string)
                .collect(),
            frontchannel_logout_uri: oidc.frontchannel_logout_url.as_ref().map(Url::to_string),
            backchannel_logout_uri: oidc
                .backchannel_logout
                .as_ref()
                .map(|logout| logout.url.to_string()),
            require_pushed_authorization_requests: oidc.require_par,
        }
    }
}

impl ClientMetadata {
    /// `base` with this metadata, and the secret issued when it now authenticates with one it
    /// did not have.
    fn applied(
        self,
        base: Client,
        scopes: &[ClientScope],
    ) -> OAuthResult<(Client, Option<Secret>)> {
        let grant_types = self.grant_types()?;
        self.check_response_types(&grant_types)?;
        let redirect_uris = urls(&self.redirect_uris, Reason::InvalidRedirectUri)?;
        if redirect_uris.iter().any(|uri| uri.fragment().is_some())
            || (grant_types.contains(&GrantType::AuthorizationCode) && redirect_uris.is_empty())
        {
            return Err(Reason::InvalidRedirectUri(refusal::REDIRECT_URIS.to_owned()).into());
        }
        let (authentication, secret) = self.authentication(&base.authentication)?;
        let client_scopes = self.client_scopes(&base, scopes)?;
        let base_oidc = base.oidc().cloned().unwrap_or_default();
        let oidc = OidcSettings {
            grant_types,
            redirect_uris,
            post_logout_redirect_uris: urls(
                &self.post_logout_redirect_uris,
                Reason::InvalidClientMetadata,
            )?,
            frontchannel_logout_url: url(self.frontchannel_logout_uri.as_deref())?,
            backchannel_logout: url(self.backchannel_logout_uri.as_deref())?.map(|url| {
                BackchannelLogout {
                    url,
                    session_required: true,
                    revoke_offline_sessions: false,
                }
            }),
            require_par: self.require_pushed_authorization_requests,
            ..base_oidc
        };
        let client = Client {
            name: self.client_name,
            home_url: url(self.client_uri.as_deref())?,
            authentication,
            client_scopes,
            ..base.with_oidc(oidc)
        };
        client
            .validate()
            .map_err(|err| Reason::InvalidClientMetadata(err.to_string()))?;
        Ok((client, secret))
    }

    fn grant_types(&self) -> OAuthResult<BTreeSet<GrantType>> {
        self.grant_types.as_ref().map_or_else(
            || {
                Ok(BTreeSet::from([
                    GrantType::AuthorizationCode,
                    GrantType::RefreshToken,
                ]))
            },
            |named| {
                named
                    .iter()
                    .map(|name| {
                        GrantType::parse(name).ok_or_else(|| {
                            Reason::InvalidClientMetadata(
                                [refusal::UNSUPPORTED_GRANT_TYPE, name].concat(),
                            )
                            .into()
                        })
                    })
                    .collect()
            },
        )
    }

    /// Only `code`, and only with the authorization code grant.
    fn check_response_types(&self, grant_types: &BTreeSet<GrantType>) -> OAuthResult<()> {
        let supported = self.response_types.iter().flatten().all(|response_type| {
            response_type == metadata::RESPONSE_TYPE_CODE
                && grant_types.contains(&GrantType::AuthorizationCode)
        });
        if supported {
            Ok(())
        } else {
            Err(
                Reason::InvalidClientMetadata(refusal::UNSUPPORTED_RESPONSE_TYPES.to_owned())
                    .into(),
            )
        }
    }

    /// The client authentication the metadata asks for; an existing secret stays.
    fn authentication(
        &self,
        current: &ClientAuthentication,
    ) -> OAuthResult<(ClientAuthentication, Option<Secret>)> {
        match self
            .token_endpoint_auth_method
            .as_deref()
            .unwrap_or(metadata::AUTH_METHOD_CLIENT_SECRET_BASIC)
        {
            metadata::AUTH_METHOD_NONE => Ok((ClientAuthentication::None, None)),
            metadata::AUTH_METHOD_CLIENT_SECRET_BASIC
            | metadata::AUTH_METHOD_CLIENT_SECRET_POST => match current {
                ClientAuthentication::ClientSecret(_) => Ok((current.clone(), None)),
                ClientAuthentication::None | ClientAuthentication::PrivateKeyJwt(_) => {
                    let (secret, hash) = generate_secret()?;
                    let stored = ClientSecret::new(StoredSecret {
                        hash,
                        expires_at: None,
                    });
                    Ok((ClientAuthentication::ClientSecret(stored), Some(secret)))
                }
            },
            metadata::AUTH_METHOD_PRIVATE_KEY_JWT => {
                let source = match (&self.jwks_uri, &self.jwks) {
                    (Some(uri), _) => JwksSource::Url(Url::parse(uri).map_err(|_| {
                        Reason::InvalidClientMetadata(refusal::JWKS_URI.to_owned())
                    })?),
                    (None, Some(Value::Object(document))) => {
                        JwksSource::Inline(Value::Object(document.clone()).to_string())
                    }
                    (None, _) => {
                        return Err(Reason::InvalidClientMetadata(
                            refusal::KEYS_REQUIRED.to_owned(),
                        )
                        .into());
                    }
                };
                Ok((ClientAuthentication::PrivateKeyJwt(source), None))
            }
            other => Err(Reason::InvalidClientMetadata(
                [refusal::UNSUPPORTED_AUTH_METHOD, other].concat(),
            )
            .into()),
        }
    }

    /// `base`'s default scopes, and as optional ones the realm's client scopes `scope` names,
    /// or `base`'s optional ones without it.
    fn client_scopes(
        &self,
        base: &Client,
        scopes: &[ClientScope],
    ) -> OAuthResult<BTreeMap<ClientScopeId, ScopeBinding>> {
        let Some(requested) = &self.scope else {
            return Ok(base.client_scopes.clone());
        };
        let optional: Vec<ClientScopeId> = requested
            .split(SPACE_DELIMITED)
            .filter(|name| !name.is_empty())
            .map(|name| {
                scopes
                    .iter()
                    .find(|scope| scope.name == name)
                    .map(|scope| scope.id)
                    .ok_or_else(|| {
                        OAuthError::from(Reason::InvalidClientMetadata(
                            [refusal::UNKNOWN_SCOPE, name].concat(),
                        ))
                    })
            })
            .collect::<OAuthResult<_>>()?;
        let defaults: BTreeMap<ClientScopeId, ScopeBinding> = base
            .scopes_bound_as(ScopeBinding::Default)
            .map(|id| (id, ScopeBinding::Default))
            .collect();
        let optional: Vec<(ClientScopeId, ScopeBinding)> = optional
            .into_iter()
            .filter(|id| !defaults.contains_key(id))
            .map(|id| (id, ScopeBinding::Optional))
            .collect();
        Ok(defaults.into_iter().chain(optional).collect())
    }
}

/// The method the client authenticates with at the token endpoint.
const fn auth_method(authentication: &ClientAuthentication) -> &'static str {
    match authentication {
        ClientAuthentication::None => metadata::AUTH_METHOD_NONE,
        ClientAuthentication::ClientSecret(_) => metadata::AUTH_METHOD_CLIENT_SECRET_BASIC,
        ClientAuthentication::PrivateKeyJwt(_) => metadata::AUTH_METHOD_PRIVATE_KEY_JWT,
    }
}

fn with_new_token(client: Client) -> OAuthResult<(Client, RegistrationAccessToken)> {
    let (secret, hash) = generate_secret()?;
    let token = RegistrationAccessToken {
        client: client.id,
        secret,
    };
    Ok((
        Client {
            registration_token: Some(hash),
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

fn url(raw: Option<&str>) -> OAuthResult<Option<Url>> {
    raw.map(|raw| Url::parse(raw).map_err(|_| Reason::InvalidClientMetadata(raw.to_owned()).into()))
        .transpose()
}

fn urls(raw: &[String], refused: fn(String) -> Reason) -> OAuthResult<BTreeSet<Url>> {
    raw.iter()
        .map(|raw| Url::parse(raw).map_err(|_| refused(raw.clone()).into()))
        .collect()
}
