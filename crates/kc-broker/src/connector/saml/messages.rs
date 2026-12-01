use chrono::TimeDelta;
use kc_crypto::KeyRing;
use kc_model::realm::SignatureAlgorithm;
use kc_model::{IdentityProvider, ProviderSignatures, RequestSigning, SignedRequests, Timestamp};
use kc_oidc::Issuer;
use kc_oidc::authorize::AuthorizationResponse;
use kc_saml::{LogoutRequest, RealmServiceProvider, Received, Response, Status};
use kc_xmlsec::Element;

use crate::broker::endpoint_url;
use crate::error::{BrokerError, BrokerResult};

use super::{SamlConnector, config, going, request_id, signer};

/// A logout request a SAML provider sent, checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestedLogout {
    pub request: LogoutRequest,
    /// Until when the request is taken, and so remembered as used.
    pub usable_until: Timestamp,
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
    /// signed with one of the provider's keys, for the endpoint, issued by the provider
    /// recently within its clock skew and not expired; refused as an invalid request
    /// otherwise.
    pub fn logout_requested(
        provider: &IdentityProvider,
        received: &Received,
        endpoint: &str,
        now: Timestamp,
    ) -> BrokerResult<RequestedLogout> {
        let config = config(provider)?;
        let signing = RequestSigning::Required {
            certificates: config.certificates.clone(),
        };
        let clock_skew = TimeDelta::from_std(config.clock_skew).unwrap_or_default();
        let request = LogoutRequest::read(received)
            .and_then(|request| request.validate(received, &signing, endpoint, now))
            .map_err(BrokerError::invalid_request)?;
        let usable_until = request
            .usable_until(now, clock_skew)
            .map_err(BrokerError::invalid_request)?;
        if request.issuer == config.entity_id {
            Ok(RequestedLogout {
                request,
                usable_until,
            })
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
