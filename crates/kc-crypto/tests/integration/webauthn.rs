//! The registration and authentication examples of the WebAuthn Level 3 specification
//! ("Test Vectors"), checked by the relying party side.

use std::collections::{BTreeMap, BTreeSet};

use data_encoding::HEXLOWER;
use kc_crypto::base64url;
use kc_crypto::webauthn::{
    AssertionResponse, AttestationResponse, Ceremony, Challenge, Counter, RelyingParty,
    WebAuthnErrorKind, authenticate, register,
};
use kc_model::realm::{CoseAlgorithm, WebAuthnPolicy};
use kc_model::{AttestationFormat, WebAuthnCredential};
use serde::Deserialize;
use url::Url;
use uuid::Uuid;

const FIXTURE: &str = include_str!("../fixtures/webauthn-test-vectors.json");

#[derive(Deserialize)]
struct Fixture {
    origin: String,
    rp_id: String,
    vectors: BTreeMap<String, Vector>,
}

#[derive(Deserialize)]
struct Vector {
    registration: Registration,
    authentication: Authentication,
}

#[derive(Deserialize)]
struct Registration {
    challenge: String,
    credential_id: String,
    aaguid: String,
    #[serde(rename = "clientDataJSON")]
    client_data_json: String,
    #[serde(rename = "attestationObject")]
    attestation_object: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Authentication {
    challenge: String,
    authenticator_data: String,
    #[serde(rename = "clientDataJSON")]
    client_data_json: String,
    signature: String,
}

fn hex(value: &str) -> Vec<u8> {
    HEXLOWER.decode(value.as_bytes()).unwrap()
}

fn challenge(value: &str) -> Challenge {
    Challenge::decode(&base64url(&hex(value))).unwrap()
}

fn fixture() -> Fixture {
    serde_json::from_str(FIXTURE).unwrap()
}

fn policy() -> WebAuthnPolicy {
    WebAuthnPolicy {
        algorithms: vec![
            CoseAlgorithm::Es256,
            CoseAlgorithm::Es384,
            CoseAlgorithm::Es512,
            CoseAlgorithm::Rs256,
            CoseAlgorithm::Ps256,
            CoseAlgorithm::EdDsa,
        ],
        ..WebAuthnPolicy::default()
    }
}

fn relying_party(fixture: &Fixture, policy: &WebAuthnPolicy) -> RelyingParty {
    let rp = RelyingParty::new(policy, &Url::parse(&fixture.origin).unwrap()).unwrap();
    assert_eq!(rp.id(), fixture.rp_id);
    rp
}

fn attestation(vector: &Vector) -> AttestationResponse {
    AttestationResponse {
        client_data_json: hex(&vector.registration.client_data_json),
        attestation_object: hex(&vector.registration.attestation_object),
        transports: BTreeSet::new(),
    }
}

fn assertion(vector: &Vector) -> AssertionResponse {
    AssertionResponse {
        credential_id: hex(&vector.registration.credential_id),
        client_data_json: hex(&vector.authentication.client_data_json),
        authenticator_data: hex(&vector.authentication.authenticator_data),
        signature: hex(&vector.authentication.signature),
        user_handle: None,
    }
}

fn registered(fixture: &Fixture, name: &str) -> Result<WebAuthnCredential, WebAuthnErrorKind> {
    let vector = &fixture.vectors[name];
    let policy = policy();
    let rp = relying_party(fixture, &policy);
    register(
        Ceremony {
            policy: &policy,
            relying_party: &rp,
            challenge: &challenge(&vector.registration.challenge),
            now: kc_model::Timestamp::now(),
        },
        &attestation(vector),
    )
    .map_err(|err| err.kind())
}

#[test]
fn supported_registrations_verify_and_their_assertions_too() {
    let fixture = fixture();
    let policy = policy();
    let rp = relying_party(&fixture, &policy);
    for (name, format) in [
        ("none-es256", AttestationFormat::None),
        ("none-es256-long-credential-id", AttestationFormat::None),
        ("packed-self-es256", AttestationFormat::Packed),
        ("packed-es256", AttestationFormat::Packed),
        ("packed-es384", AttestationFormat::Packed),
        ("packed-es512", AttestationFormat::Packed),
        ("packed-rs256", AttestationFormat::Packed),
        ("packed-eddsa", AttestationFormat::Packed),
        ("fido-u2f-es256", AttestationFormat::FidoU2f),
    ] {
        let vector = &fixture.vectors[name];
        let credential = registered(&fixture, name).unwrap_or_else(|err| panic!("{name}: {err:?}"));
        assert_eq!(credential.attestation, format, "{name}");
        assert_eq!(
            credential.credential_id,
            base64url(&hex(&vector.registration.credential_id)),
            "{name}"
        );
        let aaguid = Uuid::from_slice(&hex(&vector.registration.aaguid)).unwrap();
        assert_eq!(
            credential.aaguid,
            Some(aaguid).filter(|id| !id.is_nil()),
            "{name}"
        );

        let asserted = authenticate(
            Ceremony {
                policy: &policy,
                relying_party: &rp,
                challenge: &challenge(&vector.authentication.challenge),
                now: kc_model::Timestamp::now(),
            },
            &credential,
            &assertion(vector),
        )
        .unwrap_or_else(|err| panic!("{name}: {err:?}"));
        assert_eq!(asserted.counter, Counter::Unsupported, "{name}");
    }
}

#[test]
fn unsupported_formats_algorithms_and_cross_origin_frames_are_refused() {
    let fixture = fixture();
    for (name, kind) in [
        ("packed-ed448", WebAuthnErrorKind::UnsupportedAlgorithm),
        ("tpm-es256", WebAuthnErrorKind::UnsupportedAttestation),
        (
            "android-key-es256",
            WebAuthnErrorKind::UnsupportedAttestation,
        ),
        ("apple-es256", WebAuthnErrorKind::UnsupportedAttestation),
        ("none-es256-crossOrigin", WebAuthnErrorKind::CrossOrigin),
        ("none-es256-topOrigin", WebAuthnErrorKind::CrossOrigin),
    ] {
        assert_eq!(registered(&fixture, name), Err(kind), "{name}");
    }
}

#[test]
fn registrations_are_bound_to_challenge_origin_and_policy() {
    let fixture = fixture();
    let vector = &fixture.vectors["packed-es256"];
    let policy = policy();
    let rp = relying_party(&fixture, &policy);
    let response = attestation(vector);
    let verify = |policy: &WebAuthnPolicy, rp: &RelyingParty, challenge: &Challenge| {
        register(
            Ceremony {
                policy,
                relying_party: rp,
                challenge,
                now: kc_model::Timestamp::now(),
            },
            &response,
        )
        .map_err(|err| err.kind())
    };
    let expected = challenge(&vector.registration.challenge);
    assert_eq!(
        verify(&policy, &rp, &Challenge::generate().unwrap()),
        Err(WebAuthnErrorKind::ChallengeMismatch)
    );
    let elsewhere =
        RelyingParty::new(&policy, &Url::parse("https://example.com").unwrap()).unwrap();
    assert_eq!(
        verify(&policy, &elsewhere, &expected),
        Err(WebAuthnErrorKind::OriginMismatch)
    );
    let only_rsa = WebAuthnPolicy {
        algorithms: vec![CoseAlgorithm::Rs256],
        ..policy.clone()
    };
    assert_eq!(
        verify(&only_rsa, &rp, &expected),
        Err(WebAuthnErrorKind::AlgorithmNotAllowed)
    );
    let aaguid = Uuid::from_slice(&hex(&vector.registration.aaguid)).unwrap();
    let listed = WebAuthnPolicy {
        acceptable_aaguids: BTreeSet::from([aaguid]),
        ..policy.clone()
    };
    assert_eq!(
        verify(&listed, &rp, &expected),
        Err(WebAuthnErrorKind::AuthenticatorNotAllowed),
        "no configured root vouches for the certificate of the statement"
    );
    let unlisted = WebAuthnPolicy {
        acceptable_aaguids: BTreeSet::from([Uuid::from_u128(1)]),
        ..policy.clone()
    };
    assert_eq!(
        verify(&unlisted, &rp, &expected),
        Err(WebAuthnErrorKind::AuthenticatorNotAllowed)
    );
    let tampered = AttestationResponse {
        attestation_object: flip_last_byte(&response.attestation_object),
        ..response.clone()
    };
    assert!(
        register(
            Ceremony {
                policy: &policy,
                relying_party: &rp,
                challenge: &expected,
                now: kc_model::Timestamp::now(),
            },
            &tampered,
        )
        .is_err()
    );
}

#[test]
fn an_allow_list_needs_an_attestation() {
    let fixture = fixture();
    let vector = &fixture.vectors["none-es256"];
    let aaguid = Uuid::from_slice(&hex(&vector.registration.aaguid)).unwrap();
    let policy = WebAuthnPolicy {
        acceptable_aaguids: BTreeSet::from([aaguid]),
        ..policy()
    };
    let rp = relying_party(&fixture, &policy);
    assert_eq!(
        register(
            Ceremony {
                policy: &policy,
                relying_party: &rp,
                challenge: &challenge(&vector.registration.challenge),
                now: kc_model::Timestamp::now(),
            },
            &attestation(vector),
        )
        .map_err(|err| err.kind()),
        Err(WebAuthnErrorKind::AuthenticatorNotAllowed)
    );
}

#[test]
fn assertions_are_bound_to_signature_challenge_and_credential() {
    let fixture = fixture();
    let vector = &fixture.vectors["packed-self-es256"];
    let credential = registered(&fixture, "packed-self-es256").unwrap();
    let policy = policy();
    let rp = relying_party(&fixture, &policy);
    let expected = challenge(&vector.authentication.challenge);
    let verify =
        |credential: &WebAuthnCredential, response: &AssertionResponse, challenge: &Challenge| {
            authenticate(
                Ceremony {
                    policy: &policy,
                    relying_party: &rp,
                    challenge,
                    now: kc_model::Timestamp::now(),
                },
                credential,
                response,
            )
            .map(|asserted| asserted.counter)
            .map_err(|err| err.kind())
        };
    let response = assertion(vector);
    assert_eq!(
        verify(&credential, &response, &expected),
        Ok(Counter::Unsupported)
    );
    let forged = AssertionResponse {
        signature: flip_last_byte(&response.signature),
        ..response.clone()
    };
    assert_eq!(
        verify(&credential, &forged, &expected),
        Err(WebAuthnErrorKind::InvalidSignature)
    );
    assert_eq!(
        verify(&credential, &response, &Challenge::generate().unwrap()),
        Err(WebAuthnErrorKind::ChallengeMismatch)
    );
    let other = WebAuthnCredential {
        credential_id: base64url(b"other"),
        ..credential.clone()
    };
    assert_eq!(
        verify(&other, &response, &expected),
        Err(WebAuthnErrorKind::CredentialMismatch)
    );
    let counted = WebAuthnCredential {
        sign_count: 7,
        ..credential.clone()
    };
    assert_eq!(
        verify(&counted, &response, &expected),
        Ok(Counter::Regressed {
            stored: 7,
            received: 0
        })
    );
    let single_device = WebAuthnCredential {
        backup: kc_model::BackupState::SingleDevice,
        ..credential
    };
    assert_eq!(
        verify(&single_device, &response, &expected),
        Err(WebAuthnErrorKind::BackupEligibilityChanged)
    );
}

fn flip_last_byte(bytes: &[u8]) -> Vec<u8> {
    bytes
        .iter()
        .enumerate()
        .map(|(index, &byte)| {
            if index + 1 == bytes.len() {
                byte ^ 1
            } else {
                byte
            }
        })
        .collect()
}
