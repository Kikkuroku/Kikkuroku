//! What the WebAuthn authenticators and required actions share: the realm's relying party,
//! challenges kept in session notes, the user's credentials and the browser's answers.

use std::sync::Arc;

use kc_crypto::from_base64url;
use kc_crypto::webauthn::{
    AssertionResponse, AttestationResponse, CeremonyVerifier, Challenge, NativeVerifier,
    RelyingParty,
};
use kc_model::realm::WebAuthnPolicy;
use kc_model::{
    AuthenticationSession, AuthenticatorTransport, Credential, CredentialData, CredentialKind,
    Realm, StringMap, UserId, WebAuthnCredential,
};
use kc_storage::TenantTransaction;
use serde_json::Value;
use url::Url;

use crate::error::{AuthError, AuthErrorKind, AuthResult};
use crate::form::Form;
use crate::vocabulary::{TRANSPORTS_SEPARATOR, field, note};

/// The WebAuthn implementation flow steps and required actions verify with.
pub type Verifier = Arc<dyn CeremonyVerifier>;

/// The built-in [`Verifier`].
pub fn native_verifier() -> Verifier {
    Arc::new(NativeVerifier)
}

/// Which WebAuthn credentials a step works with.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum Role {
    /// Security keys as a second factor, under the realm's WebAuthn policy.
    SecondFactor,
    /// Passkeys as a first factor, under the realm's passwordless policy.
    Passkey,
}

impl Role {
    pub(crate) const fn policy(self, realm: &Realm) -> &WebAuthnPolicy {
        match self {
            Self::SecondFactor => &realm.credentials.webauthn,
            Self::Passkey => &realm.credentials.passwordless,
        }
    }

    pub(crate) const fn kind(self) -> CredentialKind {
        match self {
            Self::SecondFactor => CredentialKind::WebAuthn,
            Self::Passkey => CredentialKind::Passkey,
        }
    }

    pub(crate) const fn is_passkey(self) -> bool {
        matches!(self, Self::Passkey)
    }

    pub(crate) fn relying_party(self, realm: &Realm, issuer: &Url) -> AuthResult<RelyingParty> {
        RelyingParty::new(self.policy(realm), issuer)
            .map_err(|err| AuthError::new(AuthErrorKind::Internal, err))
    }

    /// The user's credentials of this role, each with its WebAuthn data.
    pub(crate) async fn credentials(
        self,
        tx: &dyn TenantTransaction,
        realm: &Realm,
        user: UserId,
    ) -> AuthResult<Vec<(Credential, WebAuthnCredential)>> {
        Ok(tx
            .credentials()
            .list_for_user(realm.context(), user)
            .await?
            .into_iter()
            .filter(|credential| credential.kind() == self.kind())
            .filter_map(|credential| match &credential.data {
                CredentialData::WebAuthn(webauthn) => {
                    let webauthn = webauthn.clone();
                    Some((credential, webauthn))
                }
                _ => None,
            })
            .collect())
    }
}

/// A fresh challenge and the session notes that keep it for the answer.
pub(crate) fn new_challenge() -> AuthResult<(Challenge, StringMap)> {
    let challenge = Challenge::generate()?;
    let notes = StringMap::from([(note::WEBAUTHN_CHALLENGE.to_owned(), challenge.encoded())]);
    Ok((challenge, notes))
}

/// The challenge the page showing the session's current step carries.
pub(crate) fn stored_challenge(session: &AuthenticationSession) -> Option<Challenge> {
    session
        .notes
        .get(note::WEBAUTHN_CHALLENGE)
        .and_then(|encoded| Challenge::decode(encoded).ok())
}

/// What a form answered to a WebAuthn page.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Answer<T> {
    Response(T),
    /// The browser could not run the ceremony.
    Unavailable,
    Malformed,
}

impl<T> Answer<T> {
    fn of(form: &Form, read: impl FnOnce() -> Option<T>) -> Self {
        if form.get(field::WEBAUTHN_ERROR).is_some() {
            Self::Unavailable
        } else {
            read().map_or(Self::Malformed, Self::Response)
        }
    }
}

/// Whether `form` answers a WebAuthn ceremony rather than another form on the same page.
pub(crate) fn answers_ceremony(form: &Form) -> bool {
    form.get(field::AUTHENTICATOR_DATA).is_some() || form.get(field::WEBAUTHN_ERROR).is_some()
}

pub(crate) fn assertion(form: &Form) -> Answer<AssertionResponse> {
    Answer::of(form, || {
        Some(AssertionResponse {
            credential_id: decoded(form, field::CREDENTIAL_ID)?,
            client_data_json: decoded(form, field::CLIENT_DATA_JSON)?,
            authenticator_data: decoded(form, field::AUTHENTICATOR_DATA)?,
            signature: decoded(form, field::SIGNATURE)?,
            user_handle: match form.get(field::USER_HANDLE) {
                Some(handle) => Some(from_base64url(handle).ok()?),
                None => None,
            },
        })
    })
}

pub(crate) fn attestation(form: &Form) -> Answer<AttestationResponse> {
    Answer::of(form, || {
        Some(AttestationResponse {
            client_data_json: decoded(form, field::CLIENT_DATA_JSON)?,
            attestation_object: decoded(form, field::ATTESTATION_OBJECT)?,
            transports: form
                .get(field::TRANSPORTS)
                .into_iter()
                .flat_map(|transports| transports.split(TRANSPORTS_SEPARATOR))
                .filter_map(transport)
                .collect(),
        })
    })
}

fn decoded(form: &Form, name: &str) -> Option<Vec<u8>> {
    form.get(name).and_then(|value| from_base64url(value).ok())
}

/// Transports the model does not know are dropped.
fn transport(name: &str) -> Option<AuthenticatorTransport> {
    serde_json::from_value(Value::String(name.trim().to_owned())).ok()
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    fn form(fields: &[(&str, &str)]) -> Form {
        Form::new(
            fields
                .iter()
                .map(|&(name, value)| (name.to_owned(), value.to_owned())),
        )
    }

    #[test]
    fn attestations_keep_known_transports() {
        let answer = attestation(&form(&[
            (field::CLIENT_DATA_JSON, "e30"),
            (field::ATTESTATION_OBJECT, "oA"),
            (field::TRANSPORTS, "usb,hybrid,carrier-pigeon"),
        ]));
        let Answer::Response(response) = answer else {
            panic!("a response was expected, got {answer:?}");
        };
        assert_eq!(
            response.transports,
            BTreeSet::from([AuthenticatorTransport::Usb, AuthenticatorTransport::Hybrid])
        );
    }

    #[test]
    fn browser_errors_and_broken_fields_are_told_apart() {
        assert_eq!(
            assertion(&form(&[(field::WEBAUTHN_ERROR, "NotAllowedError")])),
            Answer::Unavailable
        );
        assert_eq!(
            assertion(&form(&[(field::AUTHENTICATOR_DATA, "not base64!")])),
            Answer::Malformed
        );
        assert!(answers_ceremony(&form(&[(
            field::AUTHENTICATOR_DATA,
            "AA"
        )])));
        assert!(!answers_ceremony(&form(&[(field::USERNAME, "jane")])));
    }
}
