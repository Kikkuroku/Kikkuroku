use crate::error::Reason;
use crate::params::Params;
use crate::vocabulary::{limit, param};

/// The parameters stored with a login besides `state`, and the most bytes of each.
const BOUNDED: [(&str, usize); 6] = [
    (param::NONCE, limit::NONCE_BYTES),
    (param::SCOPE, limit::SCOPE_BYTES),
    (param::LOGIN_HINT, limit::LOGIN_HINT_BYTES),
    (param::CLAIMS, limit::CLAIMS_BYTES),
    (param::ACR_VALUES, limit::ACR_VALUES_BYTES),
    (param::UI_LOCALES, limit::UI_LOCALES_BYTES),
];

/// Refuses a request too large as a whole, or whose `state` is: neither can be sent back to
/// the client, whose answer carries the `state`.
pub(super) fn sendable(params: &Params) -> Result<(), Reason> {
    if params.bytes() > limit::AUTHORIZATION_REQUEST_BYTES {
        Err(Reason::RequestTooLarge)
    } else {
        within(params, param::STATE, limit::STATE_BYTES)
    }
}

/// Refuses a request with a parameter over its limit.
pub(super) fn bounded(params: &Params) -> Result<(), Reason> {
    BOUNDED
        .into_iter()
        .try_for_each(|(name, bytes)| within(params, name, bytes))
}

fn within(params: &Params, name: &'static str, bytes: usize) -> Result<(), Reason> {
    match params.get(name) {
        Some(value) if value.len() > bytes => Err(Reason::ParameterTooLong(name)),
        _ => Ok(()),
    }
}

/// The `dpop_jkt` of the request, a SHA-256 JWK thumbprint (RFC 9449 section 10).
pub(super) fn thumbprint(params: &Params) -> Result<Option<String>, Reason> {
    match params.get(param::DPOP_JKT) {
        Some(jkt) if sha256_digest(jkt) => Ok(Some(jkt.to_owned())),
        Some(_) => Err(Reason::InvalidDpopJkt),
        None => Ok(None),
    }
}

/// Whether `value` is written as a SHA-256 digest in unpadded base64url.
pub(super) fn sha256_digest(value: &str) -> bool {
    value.len() == limit::SHA256_DIGEST_CHARS
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || limit::BASE64URL_SYMBOLS.contains(&c))
}

#[cfg(test)]
mod tests {
    use kc_model::{Client, ClientId, OidcSettings, RealmId, TenantContext, TenantId};
    use url::Url;

    use crate::authorize::{AuthorizeError, validate};
    use crate::error::OAuthErrorKind;
    use crate::params::Params;
    use crate::vocabulary::{limit, param, pkce, response_type};

    const REDIRECT_URI: &str = "https://app.example/cb";
    const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
    /// Around the text of a `claims` object.
    const OPEN: &str = "{\"x\":\"";
    const CLOSE: &str = "\"}";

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

    fn checked(extra: &[(&str, &str)]) -> Result<(), AuthorizeError> {
        let base = [
            (param::CLIENT_ID, "spa"),
            (param::RESPONSE_TYPE, response_type::CODE),
            (param::CODE_CHALLENGE, CHALLENGE),
            (param::CODE_CHALLENGE_METHOD, pkce::S256),
        ];
        let overridden = |name: &str| extra.iter().any(|(given, _)| *given == name);
        let params = Params::parse(
            base.into_iter()
                .filter(|(name, _)| !overridden(name))
                .chain(extra.iter().copied())
                .map(|(name, value)| (name.to_owned(), value.to_owned())),
        )
        .unwrap();
        validate(Some(&client()), Vec::new(), &params).map(drop)
    }

    fn redirected(result: Result<(), AuthorizeError>) -> Option<OAuthErrorKind> {
        match result {
            Err(AuthorizeError::Redirect { error, .. }) => Some(error.kind()),
            _ => None,
        }
    }

    #[test]
    fn oversized_parameters_are_refused() {
        for (name, bytes) in [
            (param::NONCE, limit::NONCE_BYTES),
            (param::SCOPE, limit::SCOPE_BYTES),
            (param::LOGIN_HINT, limit::LOGIN_HINT_BYTES),
            (param::CLAIMS, limit::CLAIMS_BYTES),
            (param::ACR_VALUES, limit::ACR_VALUES_BYTES),
            (param::UI_LOCALES, limit::UI_LOCALES_BYTES),
        ] {
            let allowed = if name == param::CLAIMS {
                [OPEN, &"a".repeat(bytes - OPEN.len() - CLOSE.len()), CLOSE].concat()
            } else {
                "a".repeat(bytes)
            };
            assert_ne!(
                redirected(checked(&[(name, &allowed)])),
                Some(OAuthErrorKind::InvalidRequest),
                "{name} at its limit"
            );
            let oversized = "a".repeat(bytes + 1);
            assert_eq!(
                redirected(checked(&[(name, &oversized)])),
                Some(OAuthErrorKind::InvalidRequest),
                "{name} over its limit"
            );
        }
    }

    #[test]
    fn an_oversized_state_or_request_is_shown_not_sent_back() {
        assert!(checked(&[(param::STATE, &"s".repeat(limit::STATE_BYTES))]).is_ok());
        assert!(matches!(
            checked(&[(param::STATE, &"s".repeat(limit::STATE_BYTES + 1))]),
            Err(AuthorizeError::Show(_))
        ));
        assert!(matches!(
            checked(&[("unknown", &"u".repeat(limit::AUTHORIZATION_REQUEST_BYTES))]),
            Err(AuthorizeError::Show(_))
        ));
    }

    #[test]
    fn challenges_that_are_no_s256_values_are_refused() {
        assert!(checked(&[]).is_ok());
        for challenge in [
            "short",
            &CHALLENGE.replace('-', "+"),
            &[CHALLENGE, "A"].concat(),
            &[CHALLENGE, "="].concat(),
            &"a".repeat(1000),
        ] {
            assert_eq!(
                redirected(checked(&[(param::CODE_CHALLENGE, challenge)])),
                Some(OAuthErrorKind::InvalidRequest),
                "{challenge}"
            );
        }
    }

    #[test]
    fn digests_are_43_characters_of_base64url() {
        assert!(super::sha256_digest(CHALLENGE));
        assert!(!super::sha256_digest(""));
        assert!(!super::sha256_digest(&CHALLENGE.replace('-', "/")));
        assert!(!super::sha256_digest(&CHALLENGE.replace('E', "\u{e9}")));
    }

    #[test]
    fn dpop_jkt_is_a_sha_256_thumbprint() {
        assert!(checked(&[(param::DPOP_JKT, CHALLENGE)]).is_ok());
        for jkt in ["thumbprint", &[CHALLENGE, "A"].concat(), &"a".repeat(1000)] {
            assert_eq!(
                redirected(checked(&[(param::DPOP_JKT, jkt)])),
                Some(OAuthErrorKind::InvalidRequest),
                "{jkt}"
            );
        }
    }
}
