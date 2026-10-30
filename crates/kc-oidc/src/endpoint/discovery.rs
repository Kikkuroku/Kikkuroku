use kc_crypto::JwkAlgorithm;
use kc_crypto::KeyRing;
use kc_model::vocabulary::scope::OPENID;
use kc_model::{
    AcrValue, ClientScope, ContentEncryptionAlgorithm, GrantType, KeyAlgorithm,
    KeyManagementAlgorithm,
};
use serde::Serialize;

use crate::vocabulary::{metadata, pkce, prompt, response_mode};

/// Algorithms accepted for client assertions.
/// What client assertions, DPoP proofs and request objects may be signed with.
const ASYMMETRIC_ALGORITHMS: [KeyAlgorithm; 10] = [
    KeyAlgorithm::Rs256,
    KeyAlgorithm::Rs384,
    KeyAlgorithm::Rs512,
    KeyAlgorithm::Ps256,
    KeyAlgorithm::Ps384,
    KeyAlgorithm::Ps512,
    KeyAlgorithm::Es256,
    KeyAlgorithm::Es384,
    KeyAlgorithm::Es512,
    KeyAlgorithm::EdDsa,
];

const AUTHENTICATED_METHODS: [&str; 5] = [
    metadata::AUTH_METHOD_CLIENT_SECRET_BASIC,
    metadata::AUTH_METHOD_CLIENT_SECRET_POST,
    metadata::AUTH_METHOD_PRIVATE_KEY_JWT,
    metadata::AUTH_METHOD_TLS_CLIENT_AUTH,
    metadata::AUTH_METHOD_SELF_SIGNED_TLS_CLIENT_AUTH,
];

/// URLs of a realm's endpoints.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endpoints {
    pub authorization: String,
    pub token: String,
    pub introspection: String,
    pub revocation: String,
    pub pushed_authorization_request: String,
    pub device_authorization: String,
    /// CIBA's backchannel authentication endpoint.
    pub backchannel_authentication: String,
    pub userinfo: String,
    pub jwks: String,
    /// RP-initiated logout.
    pub end_session: String,
    /// Dynamic client registration (RFC 7591).
    pub registration: String,
}

/// OpenID Provider metadata (OpenID Connect Discovery 1.0, RFC 8414).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "the specifications define these metadata members as booleans"
)]
pub struct ProviderMetadata {
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub introspection_endpoint: String,
    pub revocation_endpoint: String,
    pub pushed_authorization_request_endpoint: String,
    pub device_authorization_endpoint: String,
    pub backchannel_authentication_endpoint: String,
    pub userinfo_endpoint: String,
    pub jwks_uri: String,
    pub end_session_endpoint: String,
    pub registration_endpoint: String,
    pub grant_types_supported: Vec<&'static str>,
    pub response_types_supported: Vec<&'static str>,
    pub subject_types_supported: Vec<&'static str>,
    pub id_token_signing_alg_values_supported: Vec<KeyAlgorithm>,
    /// What ID tokens may be encrypted for clients with, for the keys they publish.
    pub id_token_encryption_alg_values_supported: Vec<KeyManagementAlgorithm>,
    pub id_token_encryption_enc_values_supported: Vec<ContentEncryptionAlgorithm>,
    pub userinfo_encryption_alg_values_supported: Vec<KeyManagementAlgorithm>,
    pub userinfo_encryption_enc_values_supported: Vec<ContentEncryptionAlgorithm>,
    pub token_endpoint_auth_methods_supported: Vec<&'static str>,
    pub token_endpoint_auth_signing_alg_values_supported: Vec<KeyAlgorithm>,
    pub dpop_signing_alg_values_supported: Vec<KeyAlgorithm>,
    /// Tokens can be bound to TLS client certificates (RFC 8705 section 3.3).
    pub tls_client_certificate_bound_access_tokens: bool,
    pub request_parameter_supported: bool,
    /// Only the `request_uri` of pushed requests.
    pub request_uri_parameter_supported: bool,
    pub request_object_signing_alg_values_supported: Vec<KeyAlgorithm>,
    /// What request objects may be encrypted for the realm with; none without an encryption
    /// key.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub request_object_encryption_alg_values_supported: Vec<KeyManagementAlgorithm>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub request_object_encryption_enc_values_supported: Vec<ContentEncryptionAlgorithm>,
    /// What JWT-secured authorization responses (JARM) may be signed with: the realm's keys.
    pub authorization_signing_alg_values_supported: Vec<KeyAlgorithm>,
    pub introspection_endpoint_auth_methods_supported: Vec<&'static str>,
    pub revocation_endpoint_auth_methods_supported: Vec<&'static str>,
    pub scopes_supported: Vec<String>,
    pub code_challenge_methods_supported: Vec<&'static str>,
    pub response_modes_supported: Vec<&'static str>,
    pub prompt_values_supported: Vec<&'static str>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub acr_values_supported: Vec<AcrValue>,
    /// Only the ID token's `acr` member of the `claims` parameter is read.
    pub claims_parameter_supported: bool,
    pub authorization_response_iss_parameter_supported: bool,
    pub frontchannel_logout_supported: bool,
    pub frontchannel_logout_session_supported: bool,
    pub backchannel_logout_supported: bool,
    pub backchannel_logout_session_supported: bool,
    pub backchannel_token_delivery_modes_supported: Vec<&'static str>,
    pub backchannel_user_code_parameter_supported: bool,
}

impl ProviderMetadata {
    pub fn new(
        issuer: &str,
        endpoints: Endpoints,
        grant_types: impl IntoIterator<Item = GrantType>,
        keys: &KeyRing,
        scopes: &[ClientScope],
    ) -> Self {
        let signing: Vec<KeyAlgorithm> = keys
            .jwks()
            .keys
            .iter()
            .filter_map(|key| match key.alg {
                Some(JwkAlgorithm::Signature(algorithm)) => Some(algorithm),
                _ => None,
            })
            .collect();
        let encrypted = keys.encrypted_for().is_some();
        Self {
            issuer: issuer.to_owned(),
            authorization_endpoint: endpoints.authorization,
            token_endpoint: endpoints.token,
            introspection_endpoint: endpoints.introspection,
            revocation_endpoint: endpoints.revocation,
            pushed_authorization_request_endpoint: endpoints.pushed_authorization_request,
            device_authorization_endpoint: endpoints.device_authorization,
            backchannel_authentication_endpoint: endpoints.backchannel_authentication,
            userinfo_endpoint: endpoints.userinfo,
            jwks_uri: endpoints.jwks,
            end_session_endpoint: endpoints.end_session,
            registration_endpoint: endpoints.registration,
            grant_types_supported: grant_types.into_iter().map(GrantType::as_str).collect(),
            response_types_supported: vec![metadata::RESPONSE_TYPE_CODE],
            subject_types_supported: vec![metadata::SUBJECT_TYPE_PUBLIC],
            id_token_signing_alg_values_supported: signing.clone(),
            id_token_encryption_alg_values_supported: KeyManagementAlgorithm::ALL.to_vec(),
            id_token_encryption_enc_values_supported: ContentEncryptionAlgorithm::ALL.to_vec(),
            userinfo_encryption_alg_values_supported: KeyManagementAlgorithm::ALL.to_vec(),
            userinfo_encryption_enc_values_supported: ContentEncryptionAlgorithm::ALL.to_vec(),
            token_endpoint_auth_methods_supported: AUTHENTICATED_METHODS
                .into_iter()
                .chain([metadata::AUTH_METHOD_NONE])
                .collect(),
            token_endpoint_auth_signing_alg_values_supported: ASYMMETRIC_ALGORITHMS.to_vec(),
            dpop_signing_alg_values_supported: ASYMMETRIC_ALGORITHMS.to_vec(),
            tls_client_certificate_bound_access_tokens: true,
            request_parameter_supported: true,
            request_uri_parameter_supported: false,
            request_object_signing_alg_values_supported: ASYMMETRIC_ALGORITHMS.to_vec(),
            request_object_encryption_alg_values_supported: if encrypted {
                KeyManagementAlgorithm::ALL.to_vec()
            } else {
                Vec::new()
            },
            request_object_encryption_enc_values_supported: if encrypted {
                ContentEncryptionAlgorithm::ALL.to_vec()
            } else {
                Vec::new()
            },
            authorization_signing_alg_values_supported: signing,
            introspection_endpoint_auth_methods_supported: AUTHENTICATED_METHODS.to_vec(),
            revocation_endpoint_auth_methods_supported: AUTHENTICATED_METHODS
                .into_iter()
                .chain([metadata::AUTH_METHOD_NONE])
                .collect(),
            scopes_supported: [OPENID.to_owned()]
                .into_iter()
                .chain(scopes.iter().map(|scope| scope.name.to_string()))
                .collect(),
            code_challenge_methods_supported: vec![pkce::S256],
            response_modes_supported: vec![
                response_mode::QUERY,
                response_mode::FRAGMENT,
                response_mode::FORM_POST,
                response_mode::JWT,
                response_mode::QUERY_JWT,
                response_mode::FRAGMENT_JWT,
                response_mode::FORM_POST_JWT,
            ],
            prompt_values_supported: vec![prompt::NONE, prompt::LOGIN, prompt::CREATE],
            acr_values_supported: Vec::new(),
            claims_parameter_supported: true,
            authorization_response_iss_parameter_supported: true,
            frontchannel_logout_supported: true,
            frontchannel_logout_session_supported: true,
            backchannel_logout_supported: true,
            backchannel_logout_session_supported: true,
            backchannel_token_delivery_modes_supported: vec![
                metadata::BACKCHANNEL_DELIVERY_POLL,
                metadata::BACKCHANNEL_DELIVERY_PING,
            ],
            backchannel_user_code_parameter_supported: false,
        }
    }

    #[must_use]
    pub fn with_acr_values(self, acr_values: impl IntoIterator<Item = AcrValue>) -> Self {
        Self {
            acr_values_supported: acr_values.into_iter().collect(),
            ..self
        }
    }
}
