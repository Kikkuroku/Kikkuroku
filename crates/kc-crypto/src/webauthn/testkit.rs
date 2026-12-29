//! A software authenticator for tests: one ES256 credential, `none` attestation, `packed` self
//! attestation or `packed` attestation by a certificate of its own.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::string_slice,
    reason = "test support fails the test by panicking"
)]

use std::collections::BTreeSet;

use aws_lc_rs::digest::{SHA256, digest};
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};
use kc_model::{
    AttestationFormat, AuthenticatorTransport, BackupState, KeyAlgorithm, X509Certificate,
};
use serde::Serialize;
use uuid::Uuid;

use crate::jwk::EcCurve;
use crate::random::random_bytes;
use crate::vocabulary::cose::algorithm;
use crate::vocabulary::webauthn::{attestation_object, ceremony, flag, format, statement};
use crate::webauthn::authenticator_data;
use crate::webauthn::cbor::{self, Value};
use crate::webauthn::ceremony::{AssertionResponse, AttestationResponse};
use crate::webauthn::cose::es256_key;
use crate::webauthn::options::{CreationOptions, RequestOptions};
use crate::x509::{Certificate, self_signed};

const CREDENTIAL_ID_BYTES: usize = 16;
const ATTESTER: &str = "Test Authenticator Attestation";

/// Holds one credential and signs with it; settings change through the `with_*` builders.
#[derive(Debug, Clone)]
pub struct SoftwareAuthenticator {
    pkcs8: Vec<u8>,
    credential_id: Vec<u8>,
    aaguid: Uuid,
    sign_count: u32,
    user_verified: bool,
    backup: BackupState,
    attestation: AttestationFormat,
    /// The key and certificate that attest new credentials, when the authenticator has them.
    attester: Option<(Vec<u8>, Certificate)>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CollectedClientData<'a> {
    #[serde(rename = "type")]
    ceremony: &'a str,
    challenge: &'a str,
    origin: &'a str,
    cross_origin: bool,
}

impl SoftwareAuthenticator {
    /// A fresh credential that verifies the user, is bound to this device and reports no
    /// attestation.
    ///
    /// # Panics
    ///
    /// When no randomness is available.
    pub fn new() -> Self {
        let pair =
            EcdsaKeyPair::generate(&ECDSA_P256_SHA256_ASN1_SIGNING).expect("key generation works");
        Self {
            pkcs8: pair
                .to_pkcs8v1()
                .expect("generated keys serialize")
                .as_ref()
                .to_vec(),
            credential_id: random_bytes(CREDENTIAL_ID_BYTES).expect("randomness is available"),
            aaguid: Uuid::nil(),
            sign_count: 0,
            user_verified: true,
            backup: BackupState::SingleDevice,
            attestation: AttestationFormat::None,
            attester: None,
        }
    }

    #[must_use]
    pub fn with_sign_count(self, sign_count: u32) -> Self {
        Self { sign_count, ..self }
    }

    #[must_use]
    pub fn with_user_verification(self, user_verified: bool) -> Self {
        Self {
            user_verified,
            ..self
        }
    }

    #[must_use]
    pub fn with_backup(self, backup: BackupState) -> Self {
        Self { backup, ..self }
    }

    #[must_use]
    pub fn with_aaguid(self, aaguid: Uuid) -> Self {
        Self { aaguid, ..self }
    }

    /// Attests new credentials with a key of its model and that key's certificate (`packed`
    /// attestation with `x5c`); a policy trusts the model by trusting
    /// [`SoftwareAuthenticator::attestation_certificate`].
    ///
    /// # Panics
    ///
    /// When no randomness is available.
    #[must_use]
    pub fn with_attestation_certificate(self) -> Self {
        let pair =
            EcdsaKeyPair::generate(&ECDSA_P256_SHA256_ASN1_SIGNING).expect("key generation works");
        let pkcs8 = pair
            .to_pkcs8v1()
            .expect("generated keys serialize")
            .as_ref()
            .to_vec();
        let certificate = self_signed(
            &pkcs8,
            KeyAlgorithm::Es256,
            ATTESTER,
            kc_model::Timestamp::now(),
        )
        .expect("certificates of generated keys are issued");
        Self {
            attestation: AttestationFormat::Packed,
            attester: Some((pkcs8, certificate)),
            ..self
        }
    }

    /// The certificate attesting new credentials, as policies list their roots.
    pub fn attestation_certificate(&self) -> Option<X509Certificate> {
        self.attester
            .as_ref()
            .map(|(_, certificate)| X509Certificate::new(certificate.to_base64()))
    }

    /// Attests new credentials with their own key (`packed` self attestation).
    #[must_use]
    pub fn with_self_attestation(self) -> Self {
        Self {
            attestation: AttestationFormat::Packed,
            ..self
        }
    }

    pub fn credential_id(&self) -> &[u8] {
        &self.credential_id
    }

    /// Creates the credential for `options` as a browser on `origin` would.
    pub fn register(&self, options: &CreationOptions, origin: &str) -> AttestationResponse {
        let client_data_json = client_data(ceremony::CREATE, options.challenge(), origin);
        let point = self.pair().public_key().as_ref().to_vec();
        let (x, y) = point[1..].split_at(EcCurve::P256.coordinate_len());
        let authenticator_data = authenticator_data::encode(
            &rp_id_hash(options.rp_id()),
            self.flags(),
            self.sign_count,
            Some((self.aaguid, &self.credential_id, &es256_key(x, y))),
        );
        let statement = match self.attestation {
            AttestationFormat::Packed => [
                (
                    text(statement::ALGORITHM),
                    Value::Integer(i128::from(algorithm::ES256)),
                ),
                (
                    text(statement::SIGNATURE),
                    Value::Bytes(self.attest(&authenticator_data, &client_data_json)),
                ),
            ]
            .into_iter()
            .chain(self.attester.as_ref().map(|(_, certificate)| {
                (
                    text(statement::CERTIFICATES),
                    Value::Array(vec![Value::Bytes(certificate.der().to_vec())]),
                )
            }))
            .collect(),
            _ => Vec::new(),
        };
        let format = match self.attestation {
            AttestationFormat::Packed => format::PACKED,
            _ => format::NONE,
        };
        let object = Value::Map(vec![
            (text(attestation_object::FORMAT), text(format)),
            (text(attestation_object::STATEMENT), Value::Map(statement)),
            (
                text(attestation_object::AUTHENTICATOR_DATA),
                Value::Bytes(authenticator_data),
            ),
        ]);
        AttestationResponse {
            client_data_json,
            attestation_object: cbor::encode(&object),
            transports: BTreeSet::from([AuthenticatorTransport::Internal]),
        }
    }

    /// Signs an assertion for `options` as a browser on `origin` would; discoverable
    /// credentials send `user_handle`.
    pub fn assert(
        &self,
        options: &RequestOptions,
        origin: &str,
        user_handle: Option<&[u8]>,
    ) -> AssertionResponse {
        let client_data_json = client_data(ceremony::GET, options.challenge(), origin);
        let authenticator_data = authenticator_data::encode(
            &rp_id_hash(options.rp_id()),
            self.flags(),
            self.sign_count,
            None,
        );
        AssertionResponse {
            credential_id: self.credential_id.clone(),
            signature: self.sign(&authenticator_data, &client_data_json),
            client_data_json,
            authenticator_data,
            user_handle: user_handle.map(<[u8]>::to_vec),
        }
    }

    fn pair(&self) -> EcdsaKeyPair {
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &self.pkcs8)
            .expect("the key was generated here")
    }

    /// The signature of a `packed` statement: by the attester's key, else the credential's.
    fn attest(&self, authenticator_data: &[u8], client_data_json: &[u8]) -> Vec<u8> {
        match &self.attester {
            Some((pkcs8, _)) => sign_with(
                &EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8)
                    .expect("the key was generated here"),
                authenticator_data,
                client_data_json,
            ),
            None => self.sign(authenticator_data, client_data_json),
        }
    }

    fn sign(&self, authenticator_data: &[u8], client_data_json: &[u8]) -> Vec<u8> {
        sign_with(&self.pair(), authenticator_data, client_data_json)
    }

    fn flags(&self) -> u8 {
        let verified = if self.user_verified {
            flag::USER_VERIFIED
        } else {
            0
        };
        let backup = match self.backup {
            BackupState::SingleDevice => 0,
            BackupState::NotBackedUp => flag::BACKUP_ELIGIBLE,
            BackupState::BackedUp => flag::BACKUP_ELIGIBLE | flag::BACKED_UP,
        };
        flag::USER_PRESENT | verified | backup
    }
}

impl Default for SoftwareAuthenticator {
    fn default() -> Self {
        Self::new()
    }
}

fn client_data(ceremony: &str, challenge: &str, origin: &str) -> Vec<u8> {
    serde_json::to_vec(&CollectedClientData {
        ceremony,
        challenge,
        origin,
        cross_origin: false,
    })
    .unwrap_or_default()
}

fn rp_id_hash(rp_id: &str) -> Vec<u8> {
    digest(&SHA256, rp_id.as_bytes()).as_ref().to_vec()
}

fn text(value: &str) -> Value {
    Value::Text(value.to_owned())
}

fn sign_with(pair: &EcdsaKeyPair, authenticator_data: &[u8], client_data_json: &[u8]) -> Vec<u8> {
    let message = [
        authenticator_data,
        digest(&SHA256, client_data_json).as_ref(),
    ]
    .concat();
    pair.sign(&SystemRandom::new(), &message)
        .expect("signing works")
        .as_ref()
        .to_vec()
}
