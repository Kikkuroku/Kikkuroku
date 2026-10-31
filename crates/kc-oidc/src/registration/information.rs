use std::collections::BTreeMap;

use kc_model::{
    CertificateBinding, CertificateIdentity, Client, ClientAuthentication, ClientScope,
    ClientScopeId, GrantType, JwksSource, ScopeBinding,
};
use url::Url;

use super::{ClientInformation, NEVER_EXPIRES, Registered, delivery_mode_name};
use crate::vocabulary::metadata;
use kc_model::vocabulary::separator::SPACE_DELIMITED;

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
        let (jwks_uri, jwks) = match client.encryption_keys() {
            Some(JwksSource::Url(url)) => (Some(url.to_string()), None),
            Some(JwksSource::Inline(document)) => (None, serde_json::from_str(document).ok()),
            None => (None, None),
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
            id_token_encrypted_response_alg: oidc.encryption.id_token.map(|alg| alg.key_management),
            id_token_encrypted_response_enc: oidc.encryption.id_token.map(|alg| alg.content),
            userinfo_encrypted_response_alg: oidc.encryption.userinfo.map(|alg| alg.key_management),
            userinfo_encrypted_response_enc: oidc.encryption.userinfo.map(|alg| alg.content),
            request_object_encryption_alg: oidc
                .request_objects
                .encryption
                .map(|alg| alg.key_management),
            request_object_encryption_enc: oidc.request_objects.encryption.map(|alg| alg.content),
        }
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
