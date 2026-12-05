use std::collections::BTreeSet;
use std::str::FromStr;
use std::time::Duration;

use kc_model::vocabulary::separator::SPACE_DELIMITED;
use kc_model::{
    Alias, AuthorizationRequest, Client, ClientScope, GrantType, Locale, OidcRequest, OidcSettings,
    Prompt, ProtocolRequest, RedirectUriSource, RequestedAction, ResponseMode, ResponseSigning,
};
use url::Url;

use super::acr::requested_acr;
use super::limits::{bounded, sendable, sha256_digest, thumbprint};
use super::redirect::registered;
use super::response::ResponseTarget;
use crate::error::{OAuthError, Reason};
use crate::issue::Issuer;
use crate::logout::IdTokenHint;
use crate::params::Params;
use crate::restriction::{allowed, requested_resources};
use crate::scope::{GrantedScopes, ScopeRequest};
use crate::vocabulary::{param, pkce, prompt, response_mode, response_type};

/// Why an authorization request is refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthorizeError {
    /// The client or its redirect URI cannot be trusted: show the error, never redirect.
    Show(OAuthError),
    /// Report the error to the client.
    Redirect {
        target: Box<ResponseTarget>,
        error: OAuthError,
    },
}

/// The authorization request in `params` for `client` (OAuth 2.1 section 4.1.1, OpenID
/// Connect Core 3.1.2.1). Only the authorization code flow is supported, PKCE only with
/// `S256`. Request objects are unpacked before ([`super::resolve`]), so `request` is refused.
/// Every `resource` (RFC 8707) has to be allowed for the client.
pub fn validate(
    client: Option<&Client>,
    realm_scopes: Vec<ClientScope>,
    params: &Params,
) -> Result<AuthorizationRequest, AuthorizeError> {
    let show = |reason: Reason| AuthorizeError::Show(reason.into());
    sendable(params).map_err(show)?;
    let client = client
        .filter(|client| client.enabled)
        .ok_or_else(|| show(Reason::UnknownClient))?;
    let settings = client.oidc().ok_or_else(|| show(Reason::UnknownClient))?;
    let (redirect_uri, redirect_uri_source) =
        registered_redirect_uri(settings, params.get(param::REDIRECT_URI)).map_err(show)?;
    let state = params.get(param::STATE).map(str::to_owned);
    let mode = params.get(param::RESPONSE_MODE).map(parse_response_mode);
    let (response_mode, secured) = mode.flatten().unwrap_or_default();
    let response_jwt = secured.then(|| ResponseSigning {
        audience: client.client_id.clone(),
        algorithm: settings.authorization_response_algorithm,
    });
    let target = ResponseTarget {
        redirect_uri: redirect_uri.clone(),
        mode: response_mode,
        state: state.clone(),
        jwt: response_jwt.clone(),
    };
    let fail = |reason: Reason| AuthorizeError::Redirect {
        target: Box::new(target.clone()),
        error: reason.into(),
    };
    if mode == Some(None) {
        return Err(fail(Reason::UnsupportedResponseMode));
    }
    bounded(params).map_err(fail)?;
    if params.get(param::REQUEST).is_some() {
        return Err(fail(Reason::RequestObjectUnsupported));
    }
    if params.get(param::REQUEST_URI).is_some() {
        return Err(fail(Reason::RequestUriUnsupported));
    }
    match params.get(param::RESPONSE_TYPE) {
        Some(response_type::CODE) => {}
        Some(_) => return Err(fail(Reason::UnsupportedResponseType)),
        None => return Err(fail(Reason::MissingParameter(param::RESPONSE_TYPE))),
    }
    if !settings.grant_types.contains(&GrantType::AuthorizationCode) {
        return Err(fail(Reason::GrantTypeNotAllowed));
    }
    let redirected = |error: OAuthError| AuthorizeError::Redirect {
        target: Box::new(target.clone()),
        error,
    };
    let scope = params.get(param::SCOPE);
    GrantedScopes::grant(client, realm_scopes, &ScopeRequest::parse(scope)).map_err(redirected)?;
    let resources = requested_resources(params)
        .and_then(|resources| allowed(client, &resources).map(|()| resources))
        .map_err(redirected)?;
    let code_challenge =
        challenge(params, client.is_public() || settings.require_pkce).map_err(fail)?;
    let prompt = prompts(params.get(param::PROMPT)).map_err(fail)?;
    let action = params
        .get(param::ACTION)
        .map(RequestedAction::from_str)
        .transpose()
        .ok()
        .filter(|action| action.is_none() || !prompt.contains(&Prompt::None))
        .ok_or_else(|| fail(Reason::InvalidAction))?;
    Ok(AuthorizationRequest {
        protocol: ProtocolRequest::OpenIdConnect(OidcRequest {
            scope: scope.map(str::to_owned),
            state,
            nonce: params.get(param::NONCE).map(str::to_owned),
            code_challenge,
            response_mode,
            dpop_jkt: thumbprint(params).map_err(fail)?,
            response_jwt,
            resources,
            redirect_uri_source,
            ..OidcRequest::new(redirect_uri)
        }),
        prompt,
        max_age: params
            .get(param::MAX_AGE)
            .map(|raw| raw.parse().map(Duration::from_secs))
            .transpose()
            .map_err(|_| fail(Reason::InvalidMaxAge))?,
        login_hint: params.get(param::LOGIN_HINT).map(str::to_owned),
        acr: requested_acr(
            space_delimited(params.get(param::ACR_VALUES)).map(str::to_owned),
            params.get(param::CLAIMS),
        )
        .map_err(fail)?,
        ui_locales: space_delimited(params.get(param::UI_LOCALES))
            .filter_map(|locale| Locale::parse(locale).ok())
            .collect(),
        idp_hint: params
            .get(param::IDP_HINT)
            .and_then(|alias| Alias::parse(alias).ok()),
        action,
        id_token_subject: None,
    })
}

/// `request` with the subject of the request's `id_token_hint`, an ID token the realm issued to
/// `client`; expired tokens count. An invalid hint goes back to the client as
/// `invalid_request`.
pub fn with_id_token_hint(
    request: AuthorizationRequest,
    client: &Client,
    params: &Params,
    issuer: &Issuer<'_>,
) -> Result<AuthorizationRequest, AuthorizeError> {
    let Some(token) = params.get(param::ID_TOKEN_HINT) else {
        return Ok(request);
    };
    match IdTokenHint::verify(token, issuer) {
        Ok(hint) if hint.client == client.client_id => Ok(AuthorizationRequest {
            id_token_subject: Some(hint.subject),
            ..request
        }),
        _ => Err(match request.oidc() {
            Some(oidc) => AuthorizeError::Redirect {
                target: Box::new(ResponseTarget::of(oidc)),
                error: Reason::InvalidIdTokenHint.into(),
            },
            None => AuthorizeError::Show(Reason::InvalidIdTokenHint.into()),
        }),
    }
}

/// The given redirect URI if registered ([`registered`]), or the only registered one when none
/// is given; and which of the two it is.
fn registered_redirect_uri(
    settings: &OidcSettings,
    given: Option<&str>,
) -> Result<(Url, RedirectUriSource), Reason> {
    match given {
        Some(raw) => Url::parse(raw)
            .ok()
            .filter(|uri| registered(settings, uri))
            .map(|uri| (uri, RedirectUriSource::Requested))
            .ok_or(Reason::UnregisteredRedirectUri),
        None => match settings.redirect_uris.iter().collect::<Vec<_>>().as_slice() {
            [only] => Ok(((*only).clone(), RedirectUriSource::Registered)),
            _ => Err(Reason::MissingParameter(param::REDIRECT_URI)),
        },
    }
}

/// How the response is delivered, and whether as a signed JWT (JARM).
fn parse_response_mode(raw: &str) -> Option<(ResponseMode, bool)> {
    match raw {
        response_mode::QUERY => Some((ResponseMode::Query, false)),
        response_mode::FRAGMENT => Some((ResponseMode::Fragment, false)),
        response_mode::FORM_POST => Some((ResponseMode::FormPost, false)),
        response_mode::JWT | response_mode::QUERY_JWT => Some((ResponseMode::Query, true)),
        response_mode::FRAGMENT_JWT => Some((ResponseMode::Fragment, true)),
        response_mode::FORM_POST_JWT => Some((ResponseMode::FormPost, true)),
        _ => None,
    }
}

/// The `S256` challenge, a SHA-256 digest; `plain` is refused, and a missing challenge when
/// PKCE is required.
fn challenge(params: &Params, required: bool) -> Result<Option<String>, Reason> {
    match (
        params.get(param::CODE_CHALLENGE),
        params.get(param::CODE_CHALLENGE_METHOD),
    ) {
        (Some(challenge), Some(pkce::S256)) if sha256_digest(challenge) => {
            Ok(Some(challenge.to_owned()))
        }
        (Some(_), Some(pkce::S256)) => Err(Reason::InvalidCodeChallenge),
        (Some(_), _) => Err(Reason::UnsupportedChallengeMethod),
        (None, _) if required => Err(Reason::MissingCodeChallenge),
        (None, _) => Ok(None),
    }
}

/// `none` cannot be combined with other values (OpenID Connect Core 3.1.2.1).
fn prompts(raw: Option<&str>) -> Result<BTreeSet<Prompt>, Reason> {
    let prompts = space_delimited(raw)
        .map(|value| match value {
            prompt::NONE => Ok(Prompt::None),
            prompt::LOGIN => Ok(Prompt::Login),
            prompt::CONSENT => Ok(Prompt::Consent),
            prompt::SELECT_ACCOUNT => Ok(Prompt::SelectAccount),
            prompt::CREATE => Ok(Prompt::Create),
            _ => Err(Reason::InvalidPrompt),
        })
        .collect::<Result<BTreeSet<_>, _>>()?;
    if prompts.contains(&Prompt::None) && prompts.len() > 1 {
        Err(Reason::InvalidPrompt)
    } else {
        Ok(prompts)
    }
}

fn space_delimited(raw: Option<&str>) -> impl Iterator<Item = &str> {
    raw.into_iter()
        .flat_map(|values| values.split(SPACE_DELIMITED))
        .filter(|value| !value.is_empty())
}

#[cfg(test)]
mod tests {
    use kc_model::{
        AcrValue, ClientId, OidcSettings, RealmId, RequestedAcr, ResourceIndicator, TenantContext,
        TenantId,
    };

    use super::*;
    use crate::error::OAuthErrorKind;

    const REDIRECT_URI: &str = "https://app.example/cb";
    const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

    fn client() -> Client {
        Client::new(
            ClientId::generate(),
            TenantContext::new(TenantId::generate()).realm(RealmId::generate()),
            "spa".parse().unwrap(),
        )
        .with_oidc(OidcSettings {
            redirect_uris: [Url::parse(REDIRECT_URI).unwrap()].into(),
            ..OidcSettings::default()
        })
    }

    fn params(extra: &[(&str, &str)]) -> Params {
        let base = [
            (param::CLIENT_ID, "spa"),
            (param::RESPONSE_TYPE, response_type::CODE),
            (param::CODE_CHALLENGE, CHALLENGE),
            (param::CODE_CHALLENGE_METHOD, pkce::S256),
        ];
        let overridden = |name: &str| extra.iter().any(|(given, _)| *given == name);
        Params::parse(
            base.into_iter()
                .filter(|(name, _)| !overridden(name))
                .chain(extra.iter().copied())
                .map(|(name, value)| (name.to_owned(), value.to_owned())),
        )
        .unwrap()
    }

    fn redirected(result: Result<AuthorizationRequest, AuthorizeError>) -> OAuthErrorKind {
        match result {
            Err(AuthorizeError::Redirect { error, .. }) => error.kind(),
            other => panic!("redirected error expected, got {other:?}"),
        }
    }

    #[test]
    fn untrusted_clients_and_redirects_are_shown_not_redirected() {
        assert!(matches!(
            validate(None, Vec::new(), &params(&[])),
            Err(AuthorizeError::Show(_))
        ));
        assert!(matches!(
            validate(
                Some(&client()),
                Vec::new(),
                &params(&[(param::REDIRECT_URI, "https://evil.example/cb")])
            ),
            Err(AuthorizeError::Show(_))
        ));
    }

    #[test]
    fn the_only_registered_redirect_uri_is_the_default() {
        let request = validate(Some(&client()), Vec::new(), &params(&[])).unwrap();
        let oidc = request.oidc().unwrap();
        assert_eq!(oidc.redirect_uri.as_str(), REDIRECT_URI);
        assert_eq!(oidc.redirect_uri_source, RedirectUriSource::Registered);
        assert_eq!(oidc.code_challenge.as_deref(), Some(CHALLENGE));
        let named = validate(
            Some(&client()),
            Vec::new(),
            &params(&[(param::REDIRECT_URI, REDIRECT_URI)]),
        )
        .unwrap();
        assert_eq!(
            named.oidc().unwrap().redirect_uri_source,
            RedirectUriSource::Requested
        );
    }

    #[test]
    fn native_apps_name_the_port_they_listen_on() {
        let native = client().with_oidc(OidcSettings {
            redirect_uris: [Url::parse("http://127.0.0.1/callback").unwrap()].into(),
            ..OidcSettings::default()
        });
        let given = "http://127.0.0.1:51004/callback";
        let request = validate(
            Some(&native),
            Vec::new(),
            &params(&[(param::REDIRECT_URI, given)]),
        )
        .unwrap();
        assert_eq!(request.oidc().unwrap().redirect_uri.as_str(), given);
        assert!(matches!(
            validate(
                Some(&client()),
                Vec::new(),
                &params(&[(param::REDIRECT_URI, "https://app.example:8443/cb")])
            ),
            Err(AuthorizeError::Show(_))
        ));
    }

    #[test]
    fn protocol_errors_go_back_to_the_client() {
        let client = client();
        let check = |extra: &[(&str, &str)]| {
            redirected(validate(Some(&client), Vec::new(), &params(extra)))
        };
        assert_eq!(
            check(&[(param::RESPONSE_TYPE, "token")]),
            OAuthErrorKind::UnsupportedResponseType
        );
        assert_eq!(
            check(&[(param::CODE_CHALLENGE_METHOD, "plain")]),
            OAuthErrorKind::InvalidRequest
        );
        assert_eq!(
            check(&[(param::PROMPT, "none login")]),
            OAuthErrorKind::InvalidRequest
        );
        assert_eq!(
            check(&[(param::SCOPE, "openid unknown")]),
            OAuthErrorKind::InvalidScope
        );
        assert_eq!(
            check(&[(param::REQUEST, "eyJ")]),
            OAuthErrorKind::RequestNotSupported
        );
        assert_eq!(
            check(&[(param::CLAIMS, "not json")]),
            OAuthErrorKind::InvalidRequest
        );
    }

    #[test]
    fn public_clients_need_pkce() {
        let params = Params::parse(
            [
                (param::CLIENT_ID, "spa"),
                (param::RESPONSE_TYPE, response_type::CODE),
            ]
            .map(|(name, value)| (name.to_owned(), value.to_owned())),
        )
        .unwrap();
        match validate(Some(&client()), Vec::new(), &params) {
            Err(AuthorizeError::Redirect { error, .. }) => {
                assert_eq!(error.reason(), &Reason::MissingCodeChallenge);
            }
            other => panic!("missing PKCE should be reported, got {other:?}"),
        }
    }

    #[test]
    fn optional_parameters_are_parsed() {
        let request = validate(
            Some(&client()),
            Vec::new(),
            &params(&[
                (param::PROMPT, "login consent"),
                (param::MAX_AGE, "300"),
                (param::UI_LOCALES, "pl en"),
                (param::RESPONSE_MODE, response_mode::FORM_POST),
                (param::STATE, "xyz"),
                (param::IDP_HINT, "corp"),
                (param::ACR_VALUES, "gold  urn:silver"),
            ]),
        )
        .unwrap();
        assert_eq!(
            request.acr,
            RequestedAcr::Voluntary(vec![
                AcrValue::parse("gold").unwrap(),
                AcrValue::parse("urn:silver").unwrap()
            ])
        );
        assert_eq!(request.prompt, [Prompt::Login, Prompt::Consent].into());
        assert_eq!(request.max_age, Some(Duration::from_secs(300)));
        assert_eq!(request.ui_locales.len(), 2);
        assert_eq!(
            request.oidc().unwrap().response_mode,
            ResponseMode::FormPost
        );
        assert_eq!(request.oidc().unwrap().state.as_deref(), Some("xyz"));
        assert_eq!(request.idp_hint, Some("corp".parse().unwrap()));
    }

    const LINKING: &str = "idp-link:corp";
    const LINK_ACTION: &str = "idp-link";
    const LINKED_PROVIDER: &str = "corp";
    const MALFORMED_ACTION: &str = "not an alias";

    #[test]
    fn requested_actions_take_a_parameter_and_need_interaction() {
        let request = validate(
            Some(&client()),
            Vec::new(),
            &params(&[(param::ACTION, LINKING)]),
        )
        .unwrap();
        let action = request.action.unwrap();
        assert_eq!(action.alias.as_str(), LINK_ACTION);
        assert_eq!(action.parameter.as_deref(), Some(LINKED_PROVIDER));
        for refused in [
            params(&[(param::ACTION, LINKING), (param::PROMPT, prompt::NONE)]),
            params(&[(param::ACTION, MALFORMED_ACTION)]),
        ] {
            match validate(Some(&client()), Vec::new(), &refused) {
                Err(AuthorizeError::Redirect { error, .. }) => {
                    assert_eq!(error.reason(), &Reason::InvalidAction);
                }
                other => panic!("the action should be refused, got {other:?}"),
            }
        }
    }

    #[test]
    fn requested_resources_have_to_be_allowed_for_the_client() {
        const ORDERS: &str = "https://orders.example/api";
        const BILLING: &str = "https://billing.example/api";
        const STOCK: &str = "https://stock.example/api";
        const MALFORMED: &str = "orders";
        let allowed: BTreeSet<ResourceIndicator> = [ORDERS, BILLING]
            .iter()
            .map(|resource| ResourceIndicator::parse(resource).unwrap())
            .collect();
        let client = client().with_oidc(OidcSettings {
            allowed_resources: allowed.clone(),
            ..client().oidc().unwrap().clone()
        });
        let check = |extra: &[(&str, &str)]| validate(Some(&client), Vec::new(), &params(extra));
        let request = check(&[(param::RESOURCE, ORDERS), (param::RESOURCE, BILLING)]).unwrap();
        assert_eq!(request.oidc().unwrap().resources, allowed);
        assert!(check(&[]).unwrap().oidc().unwrap().resources.is_empty());
        for (asked, expected) in [
            (STOCK, Reason::ResourcesNotAllowed(vec![STOCK.to_owned()])),
            (MALFORMED, Reason::InvalidResource),
        ] {
            match check(&[(param::RESOURCE, ORDERS), (param::RESOURCE, asked)]) {
                Err(AuthorizeError::Redirect { error, .. }) => {
                    assert_eq!(error.reason(), &expected);
                    assert_eq!(error.kind(), OAuthErrorKind::InvalidTarget);
                }
                other => panic!("{asked} should be refused, got {other:?}"),
            }
        }
    }

    #[test]
    fn jwt_response_modes_sign_the_response_for_the_client() {
        let cases = [
            (response_mode::JWT, ResponseMode::Query),
            (response_mode::QUERY_JWT, ResponseMode::Query),
            (response_mode::FRAGMENT_JWT, ResponseMode::Fragment),
            (response_mode::FORM_POST_JWT, ResponseMode::FormPost),
        ];
        for (mode, delivered) in cases {
            let request = validate(
                Some(&client()),
                Vec::new(),
                &params(&[(param::RESPONSE_MODE, mode)]),
            )
            .unwrap();
            let oidc = request.oidc().unwrap();
            assert_eq!(oidc.response_mode, delivered, "{mode}");
            let signing = oidc.response_jwt.clone().unwrap();
            assert_eq!(signing.audience.as_str(), client().client_id.as_str());
            assert_eq!(signing.algorithm, None);
        }
        let plain = validate(Some(&client()), Vec::new(), &params(&[])).unwrap();
        assert_eq!(plain.oidc().unwrap().response_jwt, None);
    }
}
