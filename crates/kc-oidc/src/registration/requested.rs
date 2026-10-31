use std::collections::{BTreeMap, BTreeSet};

use kc_crypto::x509::DistinguishedName;
use kc_model::realm::CibaDeliveryMode;
use kc_model::{
    BackchannelLogout, CertificateBinding, CertificateIdentity, Client, ClientAuthentication,
    ClientCiba, ClientScope, ClientScopeId, ClientSecret, GrantType, JwksSource, OidcSettings,
    RequestObjects, ScopeBinding, SecretHash, StoredSecret,
};
use serde_json::Value;
use url::Url;

use super::encryption::algorithms;
use super::{ClientMetadata, DELIVERY_MODES, delivery_mode_name};
use crate::error::{OAuthError, OAuthResult, Reason};
use crate::vocabulary::{metadata, registration as refusal};
use kc_model::vocabulary::separator::SPACE_DELIMITED;

impl ClientMetadata {
    /// `base` with this metadata; a client that now authenticates with a secret it did not
    /// have gets `fresh_secret`.
    pub(super) fn applied(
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
        let encryption = self.encryption(&authentication)?;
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
            request_objects: RequestObjects {
                encryption: algorithms(
                    self.request_object_encryption_alg.as_deref(),
                    self.request_object_encryption_enc.as_deref(),
                )?,
                ..base_oidc.request_objects
            },
            encryption,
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
    pub(super) fn keys(&self) -> OAuthResult<JwksSource> {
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

fn url(raw: Option<&str>) -> OAuthResult<Option<Url>> {
    raw.map(|raw| Url::parse(raw).map_err(|_| Reason::InvalidClientMetadata(raw.to_owned()).into()))
        .transpose()
}

fn urls(raw: &[String], refused: fn(String) -> Reason) -> OAuthResult<BTreeSet<Url>> {
    raw.iter()
        .map(|raw| Url::parse(raw).map_err(|_| refused(raw.clone()).into()))
        .collect()
}
