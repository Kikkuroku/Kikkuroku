use async_trait::async_trait;
use chrono::TimeDelta;
use kc_crypto::x509::Certificate;
use kc_crypto::{KeyRing, SigningKey};
use kc_model::realm::SignatureAlgorithm;
use kc_model::{
    Email, IdentityProvider, NameIdFormat, Prompt, ProviderSignatures, RequestSigning,
    SamlPrincipal, SamlProviderConfig, SignedRequests, Timestamp,
};
use kc_oidc::authorize::AuthorizationResponse;
use kc_oidc::{Claims, Issuer};
use kc_saml::vocabulary::{ID_PREFIX, parameter};
use kc_saml::{
    AssertedAttribute, AssertedName, AssertedUser, ExpectedResponse, LogoutNotice, LogoutRequest,
    Outgoing, RealmServiceProvider, Received, Response, SamlErrorKind, SignOnRequest, Status,
};
use kc_xmlsec::{Element, Limits};
use serde_json::Value;

use super::{IdentityProviderConnector, LoginCallback, LoginStart, LogoutStart};
use crate::broker::endpoint_url;
use crate::error::{BrokerError, BrokerResult};
use crate::identity::BrokeredIdentity;

/// SAML 2.0 identity providers: Web Browser SSO with the realm as their service provider, the
/// request by the provider's binding, the response posted back; single logout over the
/// provider's binding. The `state` of logins and logouts travels as `RelayState`; their
/// `nonce` makes the request's `ID`.
#[derive(Debug, Clone, Copy, Default)]
pub struct SamlConnector;

fn config(provider: &IdentityProvider) -> BrokerResult<&SamlProviderConfig> {
    provider.config.saml().ok_or_else(|| {
        BrokerError::misconfigured(format!("{} is no SAML provider", provider.alias))
    })
}

/// The `ID` of the request with `nonce`.
fn request_id(nonce: &str) -> String {
    [ID_PREFIX, nonce].concat()
}

/// The realm's key signing requests as `requests` says, of the realm's `algorithm` unless
/// they name one.
fn signer<'a>(
    requests: SignedRequests,
    realm: &Issuer<'a>,
    algorithm: SignatureAlgorithm,
) -> BrokerResult<Option<&'a SigningKey>> {
    match requests {
        SignedRequests::Unsigned => Ok(None),
        SignedRequests::Signed { algorithm: own } => realm
            .keys
            .signer(own.unwrap_or(algorithm).into())
            .map(Some)
            .ok_or_else(|| BrokerError::misconfigured("no realm key signs SAML requests")),
    }
}

/// How the browser takes `outgoing` to the provider.
fn going(outgoing: Outgoing) -> AuthorizationResponse {
    match outgoing {
        Outgoing::Redirect { location } => AuthorizationResponse::Redirect(location),
        Outgoing::Post { action, fields } => AuthorizationResponse::FormPost {
            action,
            fields: fields
                .into_iter()
                .map(|(name, value)| (name.to_owned(), value))
                .collect(),
        },
    }
}

#[async_trait]
impl IdentityProviderConnector for SamlConnector {
    async fn login_request(&self, start: &LoginStart<'_>) -> BrokerResult<AuthorizationResponse> {
        let config = config(start.provider)?;
        if config.encrypted_assertions && start.realm.keys.decryption().is_empty() {
            return Err(BrokerError::misconfigured(format!(
                "{} encrypts its assertions, and the realm has no encryption key",
                start.provider.alias
            )));
        }
        let signer = signer(config.requests, &start.realm, start.algorithm)?;
        let id = request_id(start.nonce);
        let request = SignOnRequest {
            id: &id,
            issuer: start.realm.url,
            destination: &config.single_sign_on.url,
            issued_at: start.realm.now,
            assertion_consumer: start.redirect_uri,
            name_id: config.name_id,
            force_authn: config.force_authn || start.prompt.contains(&Prompt::Login),
        };
        request
            .send(signer, config.single_sign_on.binding, Some(start.state))
            .map(going)
            .map_err(BrokerError::internal)
    }

    /// A `LogoutRequest` for the name the provider gave the user in the session, signed as
    /// login requests are; none without the provider's logout service or the name.
    async fn logout_request(
        &self,
        logout: &LogoutStart<'_>,
    ) -> BrokerResult<Option<AuthorizationResponse>> {
        let config = config(logout.provider)?;
        let (Some(service), Some(name_id)) = (
            &config.single_logout,
            AssertedName::from_notes(logout.notes),
        ) else {
            return Ok(None);
        };
        let signer = signer(config.requests, &logout.realm, logout.algorithm)?;
        let id = request_id(logout.nonce);
        let notice = LogoutNotice {
            id: &id,
            issuer: logout.realm.url,
            destination: &service.url,
            issued_at: logout.realm.now,
            name_id: &name_id,
            session_index: logout.session.session_id.as_deref(),
        };
        notice
            .send(signer, service.binding, Some(logout.state))
            .map(|outgoing| Some(going(outgoing)))
            .map_err(BrokerError::internal)
    }

    async fn identity(&self, callback: &LoginCallback<'_>) -> BrokerResult<BrokeredIdentity> {
        let config = config(callback.provider)?;
        let message = callback
            .params
            .get(parameter::SAML_RESPONSE)
            .ok_or_else(|| BrokerError::invalid_response("the answer carries no SAML response"))?;
        let received =
            Received::from_post([(parameter::SAML_RESPONSE, message)], &Limits::default())
                .map_err(BrokerError::invalid_response)?;
        let certificates: Vec<Certificate> = config
            .certificates
            .iter()
            .filter_map(|certificate| Certificate::from_base64(certificate.as_str()).ok())
            .collect();
        let in_response_to = request_id(callback.nonce);
        let expected = ExpectedResponse {
            issuer: &config.entity_id,
            audience: callback.realm.url,
            recipient: callback.redirect_uri.as_str(),
            in_response_to: &in_response_to,
            certificates: &certificates,
            signatures: config.signatures,
            now: callback.realm.now,
            clock_skew: TimeDelta::from_std(config.clock_skew).unwrap_or_default(),
            decryption: callback.realm.keys.decryption(),
            encrypted: config.encrypted_assertions,
        };
        let user = expected
            .asserted(&received)
            .map_err(|err| match err.kind() {
                SamlErrorKind::Denied => BrokerError::denied(err),
                _ => BrokerError::invalid_response(err),
            })?;
        identity(callback.provider, config, user)
    }
}

impl SamlConnector {
    /// The metadata of the realm with `issuer` and `keys` as the service provider of the SAML
    /// `provider`: its broker endpoint, its signing keys, its encryption key when the provider
    /// encrypts assertions, and the requests and assertions the provider's configuration says.
    pub fn descriptor(
        provider: &IdentityProvider,
        issuer: &str,
        keys: &KeyRing,
    ) -> BrokerResult<Element> {
        let config = config(provider)?;
        let endpoint = endpoint_url(issuer, &provider.alias)?;
        Ok(RealmServiceProvider {
            entity_id: issuer,
            endpoint: endpoint.as_str(),
            keys,
            signs_requests: matches!(config.requests, SignedRequests::Signed { .. }),
            wants_signed_assertions: config.signatures != ProviderSignatures::ResponseOrAssertion,
            name_id: config.name_id,
            encryption: keys.encrypted_for().filter(|_| config.encrypted_assertions),
        }
        .descriptor())
    }

    /// The logout request `received` of the SAML `provider` at the broker `endpoint` at `now`:
    /// signed with one of the provider's keys, for the endpoint, issued by the provider and
    /// not expired; refused as an invalid request otherwise.
    pub fn logout_requested(
        provider: &IdentityProvider,
        received: &Received,
        endpoint: &str,
        now: Timestamp,
    ) -> BrokerResult<LogoutRequest> {
        let config = config(provider)?;
        let signing = RequestSigning::Required {
            certificates: config.certificates.clone(),
        };
        let request = LogoutRequest::read(received)
            .and_then(|request| request.validate(received, &signing, endpoint, now))
            .map_err(BrokerError::invalid_request)?;
        if request.issuer == config.entity_id {
            Ok(request)
        } else {
            Err(BrokerError::invalid_request(
                "another provider issued the logout request",
            ))
        }
    }

    /// The `realm`'s answer to the logout `request` of `provider`: a `LogoutResponse`
    /// (Success) with `relay_state` at the provider's logout service, its `ID` made of
    /// `nonce`, signed as the realm's requests to the provider are, of the realm's `algorithm`
    /// unless they name one; none without the service.
    pub fn logout_answer(
        provider: &IdentityProvider,
        request: &LogoutRequest,
        realm: &Issuer<'_>,
        algorithm: SignatureAlgorithm,
        nonce: &str,
        relay_state: Option<&str>,
    ) -> BrokerResult<Option<AuthorizationResponse>> {
        let config = config(provider)?;
        let Some(service) = &config.single_logout else {
            return Ok(None);
        };
        let id = request_id(nonce);
        let response = Response {
            id: &id,
            issuer: realm.url,
            destination: &service.url,
            in_response_to: Some(&request.id),
            issued_at: realm.now,
            status: &Status::Success,
        };
        response
            .send_logout(
                signer(config.requests, realm, algorithm)?,
                service.binding,
                relay_state,
            )
            .map(|outgoing| Some(going(outgoing)))
            .map_err(BrokerError::internal)
    }
}

/// The identity `user` is at `provider`: the principal the provider's configuration names, the
/// e-mail address of an e-mail name ID, the attributes as claims by name.
fn identity(
    provider: &IdentityProvider,
    config: &SamlProviderConfig,
    user: AssertedUser,
) -> BrokerResult<BrokeredIdentity> {
    let first = |matches: &dyn Fn(&AssertedAttribute) -> bool| {
        user.attributes
            .iter()
            .find(|attribute| matches(attribute))
            .and_then(|attribute| attribute.values.first().cloned())
    };
    let named = |format: NameIdFormat| {
        user.name_id
            .as_ref()
            .filter(|name_id| name_id.format.as_deref() == Some(format.uri()))
    };
    let subject = match &config.principal {
        SamlPrincipal::NameId => user
            .name_id
            .as_ref()
            .filter(|_| named(NameIdFormat::Transient).is_none())
            .map(|name_id| name_id.value.clone()),
        SamlPrincipal::Attribute { name } => first(&|attribute| attribute.name == *name),
        SamlPrincipal::FriendlyName { name } => {
            first(&|attribute| attribute.friendly_name.as_deref() == Some(name.as_str()))
        }
    }
    .filter(|subject| !subject.is_empty())
    .ok_or_else(|| {
        BrokerError::invalid_response("the assertion names no user the provider keeps")
    })?;
    let email =
        named(NameIdFormat::EmailAddress).and_then(|name_id| Email::parse(&name_id.value).ok());
    let claims: Claims = user
        .attributes
        .iter()
        .map(|attribute| {
            (
                attribute.name.clone(),
                Value::Array(
                    attribute
                        .values
                        .iter()
                        .cloned()
                        .map(Value::String)
                        .collect(),
                ),
            )
        })
        .collect();
    Ok(BrokeredIdentity {
        provider: provider.alias.clone(),
        subject: subject.clone(),
        username: Some(subject),
        email,
        email_verified: false,
        first_name: None,
        last_name: None,
        session_id: user.session_index,
        claims,
        session_notes: user.name_id.iter().flat_map(AssertedName::notes).collect(),
        tokens: None,
    })
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use kc_model::{
        IdentityProviderId, RealmId, SamlBinding, SamlService, TenantContext, TenantId,
    };
    use url::Url;

    use super::*;

    const ALIAS: &str = "corp";
    const MAIL: &str = "urn:oid:0.9.2342.19200300.100.1.3";

    fn provider(principal: SamlPrincipal) -> (IdentityProvider, SamlProviderConfig) {
        let config = SamlProviderConfig {
            entity_id: "https://idp.example/saml".to_owned(),
            single_sign_on: SamlService {
                url: Url::parse("https://idp.example/sso").unwrap(),
                binding: SamlBinding::HttpRedirect,
            },
            single_logout: None,
            certificates: Vec::new(),
            signatures: ProviderSignatures::default(),
            requests: SignedRequests::Unsigned,
            encrypted_assertions: false,
            name_id: None,
            principal,
            force_authn: false,
            clock_skew: Duration::ZERO,
        };
        let realm = TenantContext::new(TenantId::generate()).realm(RealmId::generate());
        let provider = IdentityProvider::new(
            IdentityProviderId::generate(),
            realm,
            ALIAS.parse().unwrap(),
            config.clone().into(),
        );
        (provider, config)
    }

    fn user(name_id: Option<(NameIdFormat, &str)>) -> AssertedUser {
        AssertedUser {
            name_id: name_id.map(|(format, value)| AssertedName {
                format: Some(format.uri().to_owned()),
                name_qualifier: None,
                sp_name_qualifier: None,
                value: value.to_owned(),
            }),
            session_index: Some("idp-session".to_owned()),
            attributes: vec![
                AssertedAttribute {
                    name: MAIL.to_owned(),
                    friendly_name: Some("mail".to_owned()),
                    values: vec!["jane@corp.example".to_owned()],
                },
                AssertedAttribute {
                    name: "groups".to_owned(),
                    friendly_name: None,
                    values: vec!["staff".to_owned(), "admins".to_owned()],
                },
            ],
        }
    }

    fn identified(principal: SamlPrincipal, user: AssertedUser) -> BrokerResult<BrokeredIdentity> {
        let (provider, config) = provider(principal);
        identity(&provider, &config, user)
    }

    #[test]
    fn name_ids_name_the_user_and_attributes_become_claims() {
        let identity = identified(
            SamlPrincipal::NameId,
            user(Some((NameIdFormat::Persistent, "pairwise-1"))),
        )
        .unwrap();
        assert_eq!(identity.subject, "pairwise-1");
        assert_eq!(identity.username.as_deref(), Some("pairwise-1"));
        assert_eq!(identity.session_id.as_deref(), Some("idp-session"));
        assert_eq!(identity.email, None);
        assert_eq!(
            identity.claims.get("groups"),
            Some(&serde_json::json!(["staff", "admins"]))
        );
        assert_eq!(
            identity.claims.get(MAIL),
            Some(&serde_json::json!(["jane@corp.example"]))
        );
    }

    #[test]
    fn email_name_ids_give_the_address() {
        let identity = identified(
            SamlPrincipal::NameId,
            user(Some((NameIdFormat::EmailAddress, "jane@corp.example"))),
        )
        .unwrap();
        assert_eq!(
            identity.email.map(|email| email.as_str().to_owned()),
            Some("jane@corp.example".to_owned())
        );
    }

    #[test]
    fn transient_or_missing_name_ids_name_no_user() {
        let transient = user(Some((NameIdFormat::Transient, "_once")));
        assert!(identified(SamlPrincipal::NameId, transient).is_err());
        assert!(identified(SamlPrincipal::NameId, user(None)).is_err());
    }

    #[test]
    fn attributes_name_the_user_by_name_or_friendly_name() {
        let by_name = identified(
            SamlPrincipal::Attribute {
                name: MAIL.to_owned(),
            },
            user(Some((NameIdFormat::Transient, "_once"))),
        )
        .unwrap();
        assert_eq!(by_name.subject, "jane@corp.example");
        let by_friendly_name = identified(
            SamlPrincipal::FriendlyName {
                name: "mail".to_owned(),
            },
            user(None),
        )
        .unwrap();
        assert_eq!(by_friendly_name.subject, "jane@corp.example");
        let missing = identified(
            SamlPrincipal::FriendlyName {
                name: "uid".to_owned(),
            },
            user(None),
        );
        assert!(missing.is_err());
    }
}
