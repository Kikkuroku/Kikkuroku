use kc_crypto::JwkParams;
use kc_model::validation::{FieldPath, Refused, Validated, validated};
use kc_model::{
    AssertionEncryption, IdpInitiatedSso, Invalid, NameIdPolicy, RequestSigning, SamlSettings,
    X509Certificate,
};

use super::super::from_seconds;
use crate::vocabulary::field;

use super::choices::{
    AssertionEncryptionRepresentation, IdpInitiatedRepresentation, NameIdPolicyRepresentation,
    RequestSigningRepresentation,
};
use super::{SamlRepresentation, compact, parsed};

impl SamlRepresentation {
    /// The settings, refused at `saml.*` for certificates that do not parse, an encryption
    /// certificate without an RSA key, required signatures without certificates, and an
    /// assertion lifespan of zero.
    pub(crate) fn settings(self) -> Validated<SamlSettings> {
        let at = FieldPath::member(field::SAML);
        let requests = match self.requests {
            RequestSigningRepresentation::Optional => Ok(RequestSigning::Optional),
            RequestSigningRepresentation::Required { certificates } => {
                let path = at.at(field::REQUESTS).at(field::CERTIFICATES);
                let empty = certificates
                    .is_empty()
                    .then(|| Refused::new(path.clone(), Invalid::Empty));
                let certificates: Vec<String> =
                    certificates.iter().map(|text| compact(text)).collect();
                let refused: Vec<Refused> = certificates
                    .iter()
                    .enumerate()
                    .filter_map(|(index, certificate)| {
                        parsed(certificate, &path.index(index)).err()
                    })
                    .chain(empty)
                    .collect();
                validated(
                    RequestSigning::Required {
                        certificates: certificates.into_iter().map(X509Certificate::new).collect(),
                    },
                    refused,
                )
            }
        };
        let encryption = match self.encryption {
            AssertionEncryptionRepresentation::Disabled => Ok(AssertionEncryption::Disabled),
            AssertionEncryptionRepresentation::Enabled {
                certificate,
                method,
            } => {
                let certificate = compact(&certificate);
                let path = at.at(field::ENCRYPTION).at(field::CERTIFICATE);
                parsed(&certificate, &path)
                    .and_then(|parsed| match parsed.public_jwk().map(|jwk| jwk.params) {
                        Ok(JwkParams::Rsa { .. }) => Ok(()),
                        _ => Err(Refused::new(path.clone(), Invalid::Unsupported)),
                    })
                    .map(|()| AssertionEncryption::Enabled {
                        certificate: X509Certificate::new(certificate),
                        method,
                    })
                    .map_err(|refused| vec![refused])
            }
        };
        let lifespan = self
            .assertion_lifespan_seconds
            .filter(|seconds| *seconds == 0)
            .map(|_| Refused::new(at.at(field::ASSERTION_LIFESPAN), Invalid::NotPositive));
        let (requests, encryption) = match (requests, encryption) {
            (Ok(requests), Ok(encryption)) => (requests, encryption),
            (requests, encryption) => {
                return Err(requests
                    .err()
                    .into_iter()
                    .flatten()
                    .chain(encryption.err().into_iter().flatten())
                    .chain(lifespan)
                    .collect());
            }
        };
        validated(
            SamlSettings {
                assertion_consumers: self.assertion_consumers.into(),
                logout: self.logout.into(),
                name_id: match self.name_id {
                    NameIdPolicyRepresentation::Requested { default } => {
                        NameIdPolicy::Requested { default }
                    }
                    NameIdPolicyRepresentation::Forced { format } => {
                        NameIdPolicy::Forced { format }
                    }
                },
                signed: self.signed,
                signature_algorithm: self.signature_algorithm.map(Into::into),
                requests,
                encryption,
                binding: self.binding,
                authn_statement: self.authn_statement,
                one_time_use: self.one_time_use,
                idp_initiated: match self.idp_initiated {
                    IdpInitiatedRepresentation::Disabled => IdpInitiatedSso::Disabled,
                    IdpInitiatedRepresentation::Enabled { name, relay_state } => {
                        IdpInitiatedSso::Enabled { name, relay_state }
                    }
                },
                assertion_lifespan: self.assertion_lifespan_seconds.map(from_seconds),
            },
            lifespan,
        )
    }
}
