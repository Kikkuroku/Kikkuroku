//! Dynamic client registration (RFC 7591) and its management protocol (RFC 7592).

mod policy;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::IpAddr;

use kc_core::{redeem, service_account};
use kc_crypto::x509::DistinguishedName;
use kc_crypto::{generate_secret, verify_secret};
use kc_model::realm::{CibaDeliveryMode, RegistrationPolicy, UpdaterContext};
use kc_model::{
    BackchannelLogout, CertificateBinding, CertificateIdentity, Client, ClientAuthentication,
    ClientCiba, ClientId, ClientIdentifier, ClientRegistration, ClientScope, ClientScopeId,
    ClientSecret, GrantType, InitialAccessToken, JwksSource, OidcSettings, REDACTED, Realm,
    RealmScoped, RegistrationAccessToken, RegistrationAuth, ScopeBinding, Secret, SecretHash,
    StoredSecret, Timestamp, UserId,
};
use kc_storage::TenantTransaction;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use url::Url;

use self::policy::{Action, PolicyRequest};
pub use self::policy::{HostResolver, NoHostResolution};
use crate::client_policy::{self, Setup};
use crate::error::{OAuthError, OAuthResult, Reason};
use crate::vocabulary::{metadata, registration as refusal};
use kc_model::vocabulary::separator::SPACE_DELIMITED;

/// `client_secret_expires_at` of a secret that does not expire (RFC 7591 section 3.2.1).
const NEVER_EXPIRES: i64 = 0;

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
    /// `poll` or `ping` (CIBA section 4); the realm's mode when absent.
    pub backchannel_token_delivery_mode: Option<String>,
    pub backchannel_client_notification_endpoint: Option<String>,
    /// How a `tls_client_auth` certificate names the client: exactly one of these.
    pub tls_client_auth_subject_dn: Option<String>,
    pub tls_client_auth_san_dns: Option<String>,
    pub tls_client_auth_san_uri: Option<String>,
    pub tls_client_auth_san_ip: Option<String>,
    pub tls_client_auth_san_email: Option<String>,
    /// Tokens are bound to the TLS client certificate (RFC 8705 section 3.4).
    pub tls_client_certificate_bound_access_tokens: bool,
}

/// What the server registered for a client (RFC 7591 section 3.2.1, RFC 7592 section 3), with
/// a new registration access token. `Debug` redacts the secret and the token.
#[derive(Clone, PartialEq, Eq, Serialize)]
pub struct ClientInformation {
    pub client_id: String,
    /// Only when a secret was issued by this request.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_secret: Option<String>,
    /// With a secret: when it expires, in seconds since the epoch; `0`: it does not.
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
    #[serde(skip_serializing_if = "Option::is_none")]
    pub backchannel_token_delivery_mode: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub backchannel_client_notification_endpoint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tls_client_auth_subject_dn: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tls_client_auth_san_dns: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tls_client_auth_san_uri: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tls_client_auth_san_ip: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tls_client_auth_san_email: Option<String>,
    pub tls_client_certificate_bound_access_tokens: bool,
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

/// The registration endpoint's work for one request.
#[derive(Clone, Copy)]
pub struct Registrar<'a> {
    pub tx: &'a dyn TenantTransaction,
    pub realm: &'a Realm,
    /// The address the request came from.
    pub sender: Option<IpAddr>,
    pub resolver: &'a dyn HostResolver,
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

/// How `client` was registered; the endpoint only manages clients that registered themselves.
fn registration_auth(client: &Client) -> RegistrationAuth {
    client
        .registration
        .as_ref()
        .map_or(RegistrationAuth::Authenticated, |registration| {
            registration.auth
        })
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
            ClientAuthentication::PrivateKeyJwt(JwksSource::Url(url))
            | ClientAuthentication::SelfSignedTlsClientAuth(JwksSource::Url(url)) => {
                (Some(url.to_string()), None)
            }
            ClientAuthentication::PrivateKeyJwt(JwksSource::Inline(document))
            | ClientAuthentication::SelfSignedTlsClientAuth(JwksSource::Inline(document)) => {
                (None, serde_json::from_str(document).ok())
            }
            ClientAuthentication::None
            | ClientAuthentication::ClientSecret(_)
            | ClientAuthentication::TlsClientAuth(_) => (None, None),
        };
        let identity = match &client.authentication {
            ClientAuthentication::TlsClientAuth(identity) => Some(identity),
            _ => None,
        };
        let identity_value =
            |pick: fn(&CertificateIdentity) -> Option<String>| identity.and_then(pick);
        Self {
            client_id: client.client_id.to_string(),
            client_secret: registered
                .secret
                .as_ref()
                .map(|secret| secret.expose().to_owned()),
            client_secret_expires_at: registered.secret.as_ref().map(|_| secret_expiry(client)),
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
            backchannel_token_delivery_mode: oidc.ciba.delivery_mode.map(delivery_mode_name),
            backchannel_client_notification_endpoint: oidc
                .ciba
                .notification_endpoint
                .as_ref()
                .map(Url::to_string),
            tls_client_auth_subject_dn: identity_value(|identity| match identity {
                CertificateIdentity::SubjectDn(subject) => Some(subject.clone()),
                _ => None,
            }),
            tls_client_auth_san_dns: identity_value(|identity| match identity {
                CertificateIdentity::SanDns(name) => Some(name.clone()),
                _ => None,
            }),
            tls_client_auth_san_uri: identity_value(|identity| match identity {
                CertificateIdentity::SanUri(uri) => Some(uri.to_string()),
                _ => None,
            }),
            tls_client_auth_san_ip: identity_value(|identity| match identity {
                CertificateIdentity::SanIp(address) => Some(address.to_string()),
                _ => None,
            }),
            tls_client_auth_san_email: identity_value(|identity| match identity {
                CertificateIdentity::SanEmail(email) => Some(email.clone()),
                _ => None,
            }),
            tls_client_certificate_bound_access_tokens: oidc.certificate_binding
                == CertificateBinding::Required,
        }
    }
}

const DELIVERY_MODES: [CibaDeliveryMode; 2] = [CibaDeliveryMode::Poll, CibaDeliveryMode::Ping];

fn delivery_mode_name(mode: CibaDeliveryMode) -> &'static str {
    match mode {
        CibaDeliveryMode::Poll => metadata::BACKCHANNEL_DELIVERY_POLL,
        CibaDeliveryMode::Ping => metadata::BACKCHANNEL_DELIVERY_PING,
    }
}

impl ClientMetadata {
    /// `base` with this metadata; a client that now authenticates with a secret it did not
    /// have gets `fresh_secret`.
    fn applied(
        self,
        base: Client,
        scopes: &[ClientScope],
        fresh_secret: &SecretHash,
    ) -> OAuthResult<Client> {
        let grant_types = self.grant_types()?;
        self.check_response_types(&grant_types)?;
        let redirect_uris = urls(&self.redirect_uris, Reason::InvalidRedirectUri)?;
        if redirect_uris.iter().any(|uri| uri.fragment().is_some())
            || (grant_types.contains(&GrantType::AuthorizationCode) && redirect_uris.is_empty())
        {
            return Err(Reason::InvalidRedirectUri(refusal::REDIRECT_URIS.to_owned()).into());
        }
        let authentication = self.authentication(&base.authentication, fresh_secret)?;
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
            ciba: ClientCiba {
                delivery_mode: self.delivery_mode()?,
                notification_endpoint: url(self
                    .backchannel_client_notification_endpoint
                    .as_deref())?,
            },
            certificate_binding: if self.tls_client_certificate_bound_access_tokens {
                CertificateBinding::Required
            } else {
                CertificateBinding::Disabled
            },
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
        Ok(client)
    }

    fn delivery_mode(&self) -> OAuthResult<Option<CibaDeliveryMode>> {
        self.backchannel_token_delivery_mode
            .as_deref()
            .map(|name| {
                DELIVERY_MODES
                    .into_iter()
                    .find(|mode| delivery_mode_name(*mode) == name)
                    .ok_or_else(|| {
                        Reason::InvalidClientMetadata(
                            [refusal::UNSUPPORTED_DELIVERY_MODE, name].concat(),
                        )
                        .into()
                    })
            })
            .transpose()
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

    /// The client authentication the metadata asks for; an existing secret stays, a client
    /// switching to secrets gets `fresh_secret`.
    fn authentication(
        &self,
        current: &ClientAuthentication,
        fresh_secret: &SecretHash,
    ) -> OAuthResult<ClientAuthentication> {
        match self
            .token_endpoint_auth_method
            .as_deref()
            .unwrap_or(metadata::AUTH_METHOD_CLIENT_SECRET_BASIC)
        {
            metadata::AUTH_METHOD_NONE => Ok(ClientAuthentication::None),
            metadata::AUTH_METHOD_CLIENT_SECRET_BASIC
            | metadata::AUTH_METHOD_CLIENT_SECRET_POST => {
                if let ClientAuthentication::ClientSecret(_) = current {
                    Ok(current.clone())
                } else {
                    Ok(ClientAuthentication::ClientSecret(ClientSecret::new(
                        StoredSecret {
                            hash: fresh_secret.clone(),
                            expires_at: None,
                        },
                    )))
                }
            }
            metadata::AUTH_METHOD_PRIVATE_KEY_JWT => {
                Ok(ClientAuthentication::PrivateKeyJwt(self.keys()?))
            }
            metadata::AUTH_METHOD_SELF_SIGNED_TLS_CLIENT_AUTH => {
                Ok(ClientAuthentication::SelfSignedTlsClientAuth(self.keys()?))
            }
            metadata::AUTH_METHOD_TLS_CLIENT_AUTH => Ok(ClientAuthentication::TlsClientAuth(
                self.certificate_identity()?,
            )),
            other => Err(Reason::InvalidClientMetadata(
                [refusal::UNSUPPORTED_AUTH_METHOD, other].concat(),
            )
            .into()),
        }
    }

    /// The client's keys from `jwks_uri` or `jwks`.
    fn keys(&self) -> OAuthResult<JwksSource> {
        match (&self.jwks_uri, &self.jwks) {
            (Some(uri), _) => Url::parse(uri)
                .map(JwksSource::Url)
                .map_err(|_| Reason::InvalidClientMetadata(refusal::JWKS_URI.to_owned()).into()),
            (None, Some(Value::Object(document))) => Ok(JwksSource::Inline(
                Value::Object(document.clone()).to_string(),
            )),
            (None, _) => {
                Err(Reason::InvalidClientMetadata(refusal::KEYS_REQUIRED.to_owned()).into())
            }
        }
    }

    /// The one way the client's `tls_client_auth` certificate names it.
    fn certificate_identity(&self) -> OAuthResult<CertificateIdentity> {
        let invalid = || {
            OAuthError::from(Reason::InvalidClientMetadata(
                refusal::TLS_IDENTITY.to_owned(),
            ))
        };
        let named: Vec<OAuthResult<CertificateIdentity>> = [
            self.tls_client_auth_subject_dn.as_ref().map(|subject| {
                subject
                    .parse::<DistinguishedName>()
                    .map(|_| CertificateIdentity::SubjectDn(subject.clone()))
                    .map_err(|_| invalid())
            }),
            self.tls_client_auth_san_dns
                .as_ref()
                .map(|name| Ok(CertificateIdentity::SanDns(name.clone()))),
            self.tls_client_auth_san_uri.as_ref().map(|uri| {
                Url::parse(uri)
                    .map(CertificateIdentity::SanUri)
                    .map_err(|_| invalid())
            }),
            self.tls_client_auth_san_ip.as_ref().map(|address| {
                address
                    .parse()
                    .map(CertificateIdentity::SanIp)
                    .map_err(|_| invalid())
            }),
            self.tls_client_auth_san_email
                .as_ref()
                .map(|email| Ok(CertificateIdentity::SanEmail(email.clone()))),
        ]
        .into_iter()
        .flatten()
        .collect();
        match named.as_slice() {
            [_] => named.into_iter().next().unwrap_or_else(|| Err(invalid())),
            _ => Err(invalid()),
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
        ClientAuthentication::TlsClientAuth(_) => metadata::AUTH_METHOD_TLS_CLIENT_AUTH,
        ClientAuthentication::SelfSignedTlsClientAuth(_) => {
            metadata::AUTH_METHOD_SELF_SIGNED_TLS_CLIENT_AUTH
        }
    }
}

/// `client_secret_expires_at` of the client's current secret.
fn secret_expiry(client: &Client) -> i64 {
    client
        .authentication
        .current_secret()
        .and_then(|secret| secret.expires_at)
        .map_or(NEVER_EXPIRES, |expires_at| expires_at.timestamp())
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

fn url(raw: Option<&str>) -> OAuthResult<Option<Url>> {
    raw.map(|raw| Url::parse(raw).map_err(|_| Reason::InvalidClientMetadata(raw.to_owned()).into()))
        .transpose()
}

fn urls(raw: &[String], refused: fn(String) -> Reason) -> OAuthResult<BTreeSet<Url>> {
    raw.iter()
        .map(|raw| Url::parse(raw).map_err(|_| refused(raw.clone()).into()))
        .collect()
}
