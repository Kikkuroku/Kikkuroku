use kc_crypto::s256_challenge;
use kc_model::Client;

use crate::error::{OAuthResult, Reason};
use crate::vocabulary::pkce;

pub(super) fn pkce_required(client: &Client) -> bool {
    client.is_public() || client.oidc().is_some_and(|settings| settings.require_pkce)
}

/// RFC 7636 with `S256` only; a verifier without a challenge is rejected as a downgrade.
pub(super) fn check_pkce(
    challenge: Option<&str>,
    verifier: Option<&str>,
    required: bool,
) -> OAuthResult<()> {
    match (challenge, verifier) {
        (Some(challenge), Some(verifier)) => (well_formed(verifier)
            && s256_challenge(verifier) == challenge)
            .then_some(())
            .ok_or_else(|| Reason::InvalidCodeVerifier.into()),
        (Some(_), None) => Err(Reason::MissingCodeVerifier.into()),
        (None, Some(_)) => Err(Reason::UnexpectedCodeVerifier.into()),
        (None, None) if required => Err(Reason::PkceRequired.into()),
        (None, None) => Ok(()),
    }
}

fn well_formed(verifier: &str) -> bool {
    (pkce::MIN_VERIFIER_LENGTH..=pkce::MAX_VERIFIER_LENGTH).contains(&verifier.len())
        && verifier
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || pkce::VERIFIER_SYMBOLS.contains(&c))
}

#[cfg(test)]
mod tests {
    use super::*;

    const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";

    #[test]
    fn pkce_accepts_only_the_matching_verifier() {
        let challenge = s256_challenge(VERIFIER);
        assert!(check_pkce(Some(&challenge), Some(VERIFIER), true).is_ok());
        let wrong = format!("{VERIFIER}x");
        assert_eq!(
            check_pkce(Some(&challenge), Some(&wrong), true)
                .unwrap_err()
                .reason(),
            &Reason::InvalidCodeVerifier
        );
        assert_eq!(
            check_pkce(Some(&challenge), None, false)
                .unwrap_err()
                .reason(),
            &Reason::MissingCodeVerifier
        );
        assert_eq!(
            check_pkce(None, Some(VERIFIER), false)
                .unwrap_err()
                .reason(),
            &Reason::UnexpectedCodeVerifier
        );
        assert_eq!(
            check_pkce(None, None, true).unwrap_err().reason(),
            &Reason::PkceRequired
        );
        assert!(check_pkce(None, None, false).is_ok());
    }

    #[test]
    fn short_verifiers_are_malformed() {
        assert!(!well_formed("short"));
        assert!(!well_formed(&"a".repeat(pkce::MAX_VERIFIER_LENGTH + 1)));
        assert!(well_formed(VERIFIER));
    }
}
