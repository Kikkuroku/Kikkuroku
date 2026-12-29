use kc_model::Timestamp;
use std::collections::BTreeSet;
use std::sync::LazyLock;

use kc_crypto::from_base64url;
use kc_crypto::webauthn::testkit::SoftwareAuthenticator;
use kc_crypto::webauthn::{
    AssertionResponse, AttestationResponse, Ceremony, Challenge, CoseKey, CreationOptions,
    RelyingParty, RequestOptions, UserEntity, authenticate, register,
};
use kc_model::WebAuthnCredential;
use kc_model::realm::WebAuthnPolicy;
use url::Url;

const ORIGIN: &str = "https://example.org";
const USER: &str = "jane";

struct Fixture {
    policy: WebAuthnPolicy,
    relying_party: RelyingParty,
    challenge: Challenge,
    /// Client data of a registration and of an authentication with `challenge`.
    created: Vec<u8>,
    asserted: Vec<u8>,
    credential: WebAuthnCredential,
    credential_id: Vec<u8>,
}

static FIXTURE: LazyLock<Fixture> = LazyLock::new(|| {
    let policy = WebAuthnPolicy::default();
    let relying_party = RelyingParty::new(&policy, &Url::parse(ORIGIN).expect("a URL"))
        .expect("the origin has a host");
    let challenge = Challenge::generate().expect("randomness is available");
    let authenticator = SoftwareAuthenticator::new();
    let creation = CreationOptions::new(
        &policy,
        &relying_party,
        UserEntity::new(USER.as_bytes(), USER, USER),
        &challenge,
        Vec::new(),
    );
    let attestation = authenticator.register(&creation, ORIGIN);
    let ceremony = Ceremony {
        policy: &policy,
        relying_party: &relying_party,
        challenge: &challenge,
        now: Timestamp::now(),
    };
    let credential =
        register(ceremony, &attestation).expect("the software authenticator registers");
    let request = RequestOptions::new(&policy, &relying_party, &challenge, Vec::new());
    let assertion = authenticator.assert(&request, ORIGIN, None);
    Fixture {
        created: attestation.client_data_json,
        asserted: assertion.client_data_json,
        credential_id: authenticator.credential_id().to_vec(),
        policy,
        relying_party,
        challenge,
        credential,
    }
});

/// Reads `data` as a COSE key, as an attestation object and as authenticator data with a
/// signature. Registrations that pass must yield a readable key; assertions never verify.
pub fn webauthn(data: &[u8]) {
    let f = &*FIXTURE;
    if let Ok(key) = CoseKey::parse(data) {
        let _verified = key.verify(data, data);
    }
    let ceremony = Ceremony {
        policy: &f.policy,
        relying_party: &f.relying_party,
        challenge: &f.challenge,
        now: Timestamp::now(),
    };
    let attestation = AttestationResponse {
        client_data_json: f.created.clone(),
        attestation_object: data.to_vec(),
        transports: BTreeSet::new(),
    };
    if let Ok(credential) = register(ceremony, &attestation) {
        let key = from_base64url(&credential.public_key).expect("registered keys are base64url");
        assert!(
            CoseKey::parse(&key).is_ok(),
            "a registered key does not parse"
        );
        assert!(from_base64url(&credential.credential_id).is_ok());
    }
    let assertion = AssertionResponse {
        credential_id: f.credential_id.clone(),
        client_data_json: f.asserted.clone(),
        authenticator_data: data.to_vec(),
        signature: data.to_vec(),
        user_handle: None,
    };
    assert!(
        authenticate(ceremony, &f.credential, &assertion).is_err(),
        "a fuzzed assertion verified"
    );
}
