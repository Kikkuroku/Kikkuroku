use kc_model::BackupState;
use uuid::Uuid;

use crate::vocabulary::webauthn::{
    AAGUID_LEN, CREDENTIAL_ID_LENGTH_LEN, MAX_CREDENTIAL_ID_LEN, RP_ID_HASH_LEN, SIGN_COUNT_LEN,
    flag,
};
use crate::webauthn::cbor::{self, Value};
use crate::webauthn::cose::CoseKey;
use crate::webauthn::error::{WebAuthnError, WebAuthnResult};

/// Authenticator data (WebAuthn section 6.1), borrowed from the bytes it was read from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AuthenticatorData<'a> {
    pub(crate) rp_id_hash: &'a [u8],
    pub(crate) flags: Flags,
    pub(crate) sign_count: u32,
    pub(crate) attested: Option<AttestedCredential<'a>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AttestedCredential<'a> {
    pub(crate) aaguid: Uuid,
    pub(crate) credential_id: &'a [u8],
    /// The COSE key as the authenticator encoded it.
    pub(crate) public_key: &'a [u8],
    pub(crate) key: CoseKey,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Flags(u8);

impl Flags {
    const fn has(self, bit: u8) -> bool {
        self.0 & bit != 0
    }

    pub(crate) const fn user_present(self) -> bool {
        self.has(flag::USER_PRESENT)
    }

    pub(crate) const fn user_verified(self) -> bool {
        self.has(flag::USER_VERIFIED)
    }

    /// Backed up without being eligible is invalid.
    pub(crate) fn backup(self) -> WebAuthnResult<BackupState> {
        match (self.has(flag::BACKUP_ELIGIBLE), self.has(flag::BACKED_UP)) {
            (false, false) => Ok(BackupState::SingleDevice),
            (true, false) => Ok(BackupState::NotBackedUp),
            (true, true) => Ok(BackupState::BackedUp),
            (false, true) => Err(WebAuthnError::malformed()),
        }
    }
}

impl<'a> AuthenticatorData<'a> {
    pub(crate) fn parse(bytes: &'a [u8]) -> WebAuthnResult<Self> {
        let (rp_id_hash, rest) = split(bytes, RP_ID_HASH_LEN)?;
        let (&flags, rest) = rest.split_first().ok_or(WebAuthnError::malformed())?;
        let flags = Flags(flags);
        let (sign_count, rest) = split(rest, SIGN_COUNT_LEN)?;
        let sign_count = u32::from_be_bytes(
            sign_count
                .try_into()
                .map_err(|_| WebAuthnError::malformed())?,
        );
        let (attested, rest) = if flags.has(flag::ATTESTED_CREDENTIAL) {
            AttestedCredential::parse(rest).map(|(attested, rest)| (Some(attested), rest))?
        } else {
            (None, rest)
        };
        let rest = if flags.has(flag::EXTENSIONS) {
            match cbor::decode_prefix(rest)? {
                (Value::Map(_), rest) => rest,
                _ => return Err(WebAuthnError::malformed()),
            }
        } else {
            rest
        };
        flags.backup()?;
        if rest.is_empty() {
            Ok(Self {
                rp_id_hash,
                flags,
                sign_count,
                attested,
            })
        } else {
            Err(WebAuthnError::malformed())
        }
    }
}

impl<'a> AttestedCredential<'a> {
    fn parse(bytes: &'a [u8]) -> WebAuthnResult<(Self, &'a [u8])> {
        let (aaguid, rest) = split(bytes, AAGUID_LEN)?;
        let aaguid = Uuid::from_slice(aaguid).map_err(|_| WebAuthnError::malformed())?;
        let (length, rest) = split(rest, CREDENTIAL_ID_LENGTH_LEN)?;
        let length = length
            .try_into()
            .map(u16::from_be_bytes)
            .map(usize::from)
            .map_err(|_| WebAuthnError::malformed())?;
        if length > MAX_CREDENTIAL_ID_LEN {
            return Err(WebAuthnError::malformed());
        }
        let (credential_id, rest) = split(rest, length)?;
        let (value, after) = cbor::decode_prefix(rest)?;
        let public_key = rest
            .len()
            .checked_sub(after.len())
            .and_then(|read| rest.get(..read))
            .ok_or_else(WebAuthnError::malformed)?;
        let key = CoseKey::from_value(&value)?;
        Ok((
            Self {
                aaguid,
                credential_id,
                public_key,
                key,
            },
            after,
        ))
    }
}

fn split(bytes: &[u8], len: usize) -> WebAuthnResult<(&[u8], &[u8])> {
    bytes
        .split_at_checked(len)
        .ok_or(WebAuthnError::malformed())
}

/// Encodes authenticator data; for test authenticators.
#[cfg(any(test, feature = "testkit"))]
pub(crate) fn encode(
    rp_id_hash: &[u8],
    flags: u8,
    sign_count: u32,
    attested: Option<(Uuid, &[u8], &Value)>,
) -> Vec<u8> {
    let attested = attested.map_or_else(Vec::new, |(aaguid, credential_id, key)| {
        let length = u16::try_from(credential_id.len()).unwrap_or(u16::MAX);
        [
            aaguid.as_bytes().to_vec(),
            length.to_be_bytes().to_vec(),
            credential_id.to_vec(),
            cbor::encode(key),
        ]
        .concat()
    });
    let flags = if attested.is_empty() {
        flags
    } else {
        flags | flag::ATTESTED_CREDENTIAL
    };
    [
        rp_id_hash.to_vec(),
        vec![flags],
        sign_count.to_be_bytes().to_vec(),
        attested,
    ]
    .concat()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::webauthn::cose::es256_key;

    const RP_ID_HASH: [u8; RP_ID_HASH_LEN] = [7; RP_ID_HASH_LEN];

    #[test]
    fn reads_flags_counter_and_attested_credential() {
        let key = es256_key(&[1; 32], &[2; 32]);
        let aaguid = Uuid::from_bytes([9; AAGUID_LEN]);
        let bytes = encode(
            &RP_ID_HASH,
            flag::USER_PRESENT | flag::USER_VERIFIED | flag::BACKUP_ELIGIBLE,
            42,
            Some((aaguid, b"credential", &key)),
        );
        let data = AuthenticatorData::parse(&bytes).unwrap();
        assert_eq!(data.rp_id_hash, RP_ID_HASH);
        assert!(data.flags.user_present() && data.flags.user_verified());
        assert_eq!(data.flags.backup(), Ok(BackupState::NotBackedUp));
        assert_eq!(data.sign_count, 42);
        let attested = data.attested.unwrap();
        assert_eq!(attested.aaguid, aaguid);
        assert_eq!(attested.credential_id, b"credential");
        assert_eq!(attested.public_key, cbor::encode(&key));
    }

    #[test]
    fn rejects_truncated_trailing_and_inconsistent_data() {
        let plain = encode(&RP_ID_HASH, flag::USER_PRESENT, 1, None);
        assert!(AuthenticatorData::parse(&plain).is_ok());
        assert!(AuthenticatorData::parse(&plain[..plain.len() - 1]).is_err());
        assert!(AuthenticatorData::parse(&[plain.clone(), vec![0]].concat()).is_err());
        let backed_up_only = encode(&RP_ID_HASH, flag::USER_PRESENT | flag::BACKED_UP, 1, None);
        assert!(AuthenticatorData::parse(&backed_up_only).is_err());
        let attested_without_data = encode(
            &RP_ID_HASH,
            flag::USER_PRESENT | flag::ATTESTED_CREDENTIAL,
            1,
            None,
        );
        assert!(AuthenticatorData::parse(&attested_without_data).is_err());
    }
}
