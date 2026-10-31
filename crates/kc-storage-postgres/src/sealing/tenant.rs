use std::collections::BTreeMap;
use std::fmt;

use kc_crypto::{SealingKey, base64url, from_base64url};
use kc_model::{SealingError, SecretSealing, TenantId};

use crate::vocabulary::sealing::{DATA_KEY_CONTEXT, FORMAT, PREFIX, SEALED_CONTEXT, SEPARATOR};

/// The data keys of one tenant: the newest seals, each opens what it sealed.
pub(crate) struct TenantSealing {
    pub(super) tenant: TenantId,
    pub(super) newest: i32,
    /// The newest data key as stored, which tells it from a data key replacing it.
    pub(super) newest_wrapped: Vec<u8>,
    pub(super) keys: BTreeMap<i32, SealingKey>,
}

impl fmt::Debug for TenantSealing {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TenantSealing")
            .field("tenant", &self.tenant)
            .field("newest", &self.newest)
            .field("versions", &self.keys.keys().collect::<Vec<_>>())
            .finish_non_exhaustive()
    }
}

impl SecretSealing for TenantSealing {
    fn seal(&self, secret: &str) -> Result<String, SealingError> {
        let key = self
            .keys
            .get(&self.newest)
            .ok_or_else(|| SealingError::new("the tenant has no data key"))?;
        let sealed = key
            .seal(secret.as_bytes(), &sealed_context(self.tenant, self.newest))
            .map_err(|error| SealingError::new(error.to_string()))?;
        Ok([
            PREFIX,
            FORMAT,
            SEPARATOR,
            &self.newest.to_string(),
            SEPARATOR,
            &base64url(&sealed),
        ]
        .concat())
    }

    fn open(&self, stored: &str) -> Option<Result<String, SealingError>> {
        stored
            .strip_prefix(PREFIX)
            .map(|sealed| self.opened(sealed))
    }
}

impl TenantSealing {
    /// Whether `stored` is sealed with the newest data key.
    pub(super) fn is_newest(&self, stored: &str) -> bool {
        stored.starts_with(
            &[
                PREFIX,
                FORMAT,
                SEPARATOR,
                &self.newest.to_string(),
                SEPARATOR,
            ]
            .concat(),
        )
    }

    /// The secret `sealed`, the part after the prefix, holds.
    fn opened(&self, sealed: &str) -> Result<String, SealingError> {
        let mut parts = sealed.splitn(3, SEPARATOR);
        let (Some(format), Some(version), Some(payload)) =
            (parts.next(), parts.next(), parts.next())
        else {
            return Err(SealingError::new("the sealed secret is malformed"));
        };
        if format != FORMAT {
            return Err(SealingError::new(format!(
                "the secret is sealed in the unknown format {format}"
            )));
        }
        let version: i32 = version
            .parse()
            .map_err(|_| SealingError::new("the sealed secret names no data key"))?;
        let key = self.keys.get(&version).ok_or_else(|| {
            SealingError::new(format!(
                "the secret is sealed with data key {version}, which the tenant does not have"
            ))
        })?;
        let sealed = from_base64url(payload)
            .map_err(|_| SealingError::new("the sealed secret is malformed"))?;
        let opened = key
            .open(&sealed, &sealed_context(self.tenant, version))
            .map_err(|_| {
                SealingError::new("the sealed secret does not open: another tenant's, or changed")
            })?;
        String::from_utf8(opened.to_vec())
            .map_err(|_| SealingError::new("the sealed secret is no text"))
    }
}

/// What a secret of `tenant` sealed with its data key `version` is bound to.
fn sealed_context(tenant: TenantId, version: i32) -> Vec<u8> {
    [
        SEALED_CONTEXT,
        SEPARATOR,
        FORMAT,
        SEPARATOR,
        &tenant.to_string(),
        SEPARATOR,
        &version.to_string(),
    ]
    .concat()
    .into_bytes()
}

/// What `tenant`'s data key `version` is wrapped for.
pub(super) fn data_key_context(tenant: TenantId, version: i32) -> Vec<u8> {
    [
        DATA_KEY_CONTEXT,
        SEPARATOR,
        FORMAT,
        SEPARATOR,
        &tenant.to_string(),
        SEPARATOR,
        &version.to_string(),
    ]
    .concat()
    .into_bytes()
}
