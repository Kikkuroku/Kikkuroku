use std::collections::BTreeMap;
use std::fmt;

use kc_crypto::{SealingKey, base64url, from_base64url};
use kc_model::{SealingError, SecretSealing, TenantId};

use super::purpose::Purpose;
use super::unsealed::UnsealedSecrets;
use crate::vocabulary::sealing::{
    DATA_KEY_CONTEXT, FORMAT, PLACED_FORMAT, PREFIX, SEALED_CONTEXT, SEPARATOR,
};

/// The data keys of one tenant: the newest seals, each opens what it sealed. A secret is sealed
/// for the column and row being serialized ([`Purpose`]) and opens only there; secrets sealed in the
/// earlier format, for their tenant and data key only, still open.
pub(crate) struct TenantSealing {
    pub(super) tenant: TenantId,
    pub(super) newest: i32,
    /// The newest data key as stored, which tells it from a data key replacing it.
    pub(super) newest_wrapped: Vec<u8>,
    pub(super) keys: BTreeMap<i32, SealingKey>,
    pub(super) unsealed: UnsealedSecrets,
}

impl fmt::Debug for TenantSealing {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TenantSealing")
            .field("tenant", &self.tenant)
            .field("newest", &self.newest)
            .field("versions", &self.keys.keys().collect::<Vec<_>>())
            .field("unsealed", &self.unsealed)
            .finish_non_exhaustive()
    }
}

impl SecretSealing for TenantSealing {
    fn seal(&self, secret: &str) -> Result<String, SealingError> {
        let key = self
            .keys
            .get(&self.newest)
            .ok_or_else(|| SealingError::new("the tenant has no data key"))?;
        let context = placed_context(self.tenant, self.newest, &Purpose::current());
        let sealed = key
            .seal(secret.as_bytes(), &context)
            .map_err(|error| SealingError::new(error.to_string()))?;
        Ok([&self.newest_prefix(), base64url(&sealed).as_str()].concat())
    }

    fn open(&self, stored: &str) -> Option<Result<String, SealingError>> {
        match stored.strip_prefix(PREFIX) {
            Some(sealed) => Some(self.opened(sealed)),
            None => self.unsealed.read().map(Err),
        }
    }
}

impl TenantSealing {
    /// Whether `stored` is sealed with the newest data key in the format secrets are sealed in.
    pub(super) fn is_newest(&self, stored: &str) -> bool {
        stored.starts_with(&self.newest_prefix())
    }

    /// What starts every secret sealed now.
    fn newest_prefix(&self) -> String {
        [
            PREFIX,
            PLACED_FORMAT,
            SEPARATOR,
            &self.newest.to_string(),
            SEPARATOR,
        ]
        .concat()
    }

    /// The secret `sealed`, the part after the prefix, holds.
    fn opened(&self, sealed: &str) -> Result<String, SealingError> {
        let mut parts = sealed.splitn(3, SEPARATOR);
        let (Some(format), Some(version), Some(payload)) =
            (parts.next(), parts.next(), parts.next())
        else {
            return Err(SealingError::new("the sealed secret is malformed"));
        };
        let version: i32 = version
            .parse()
            .map_err(|_| SealingError::new("the sealed secret names no data key"))?;
        let context = match format {
            PLACED_FORMAT => placed_context(self.tenant, version, &Purpose::current()),
            FORMAT => tenant_context(self.tenant, version),
            unknown => {
                return Err(SealingError::new(format!(
                    "the secret is sealed in the unknown format {unknown}"
                )));
            }
        };
        let key = self.keys.get(&version).ok_or_else(|| {
            SealingError::new(format!(
                "the secret is sealed with data key {version}, which the tenant does not have"
            ))
        })?;
        let sealed = from_base64url(payload)
            .map_err(|_| SealingError::new("the sealed secret is malformed"))?;
        let opened = key.open(&sealed, &context).map_err(|_| {
            SealingError::new(
                "the sealed secret does not open: another tenant's, column's or row's, or changed",
            )
        })?;
        String::from_utf8(opened.to_vec())
            .map_err(|_| SealingError::new("the sealed secret is no text"))
    }
}

/// What a secret of `tenant` sealed with its data key `version` in the earlier format is bound
/// to.
fn tenant_context(tenant: TenantId, version: i32) -> Vec<u8> {
    context(SEALED_CONTEXT, FORMAT, tenant, version)
}

/// What a secret of `tenant` sealed with its data key `version` for `purpose` is bound to.
fn placed_context(tenant: TenantId, version: i32, purpose: &str) -> Vec<u8> {
    [
        context(SEALED_CONTEXT, PLACED_FORMAT, tenant, version),
        SEPARATOR.as_bytes().to_vec(),
        purpose.as_bytes().to_vec(),
    ]
    .concat()
}

/// What `tenant`'s data key `version` is wrapped for.
pub(super) fn data_key_context(tenant: TenantId, version: i32) -> Vec<u8> {
    context(DATA_KEY_CONTEXT, FORMAT, tenant, version)
}

fn context(kind: &str, format: &str, tenant: TenantId, version: i32) -> Vec<u8> {
    [
        kind,
        SEPARATOR,
        format,
        SEPARATOR,
        &tenant.to_string(),
        SEPARATOR,
        &version.to_string(),
    ]
    .concat()
    .into_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema::{Components, Realms};
    use crate::sealing::RowKey;

    const SECRET: &str = "hunter2";

    fn sealing(unsealed: UnsealedSecrets) -> TenantSealing {
        TenantSealing {
            tenant: TenantId::generate(),
            newest: 1,
            newest_wrapped: Vec::new(),
            keys: BTreeMap::from([(1, SealingKey::generate().unwrap().0)]),
            unsealed,
        }
    }

    /// `secret` as the earlier format stored it.
    fn sealed_for_the_tenant_only(sealing: &TenantSealing, secret: &str) -> String {
        let sealed = sealing.keys[&1]
            .seal(secret.as_bytes(), &tenant_context(sealing.tenant, 1))
            .unwrap();
        [
            PREFIX,
            FORMAT,
            SEPARATOR,
            "1",
            SEPARATOR,
            &base64url(&sealed),
        ]
        .concat()
    }

    fn row() -> RowKey {
        RowKey::of(&[&uuid::Uuid::now_v7()])
    }

    #[test]
    fn a_sealed_secret_opens_only_in_the_column_and_row_it_was_sealed_for() {
        let sealing = sealing(UnsealedSecrets::Refused);
        let row = row();
        let config = || Purpose::of(Components::Config, &row);
        let stored = config().scope(|| sealing.seal(SECRET)).unwrap();
        assert!(sealing.is_newest(&stored), "{stored}");
        assert_eq!(
            config().scope(|| sealing.open(&stored)),
            Some(Ok(SECRET.to_owned()))
        );
        let another_column = Purpose::of(Realms::Settings, &row).scope(|| sealing.open(&stored));
        assert!(matches!(another_column, Some(Err(_))), "{another_column:?}");
        assert!(matches!(sealing.open(&stored), Some(Err(_))));
    }

    #[test]
    fn a_sealed_secret_does_not_open_in_the_same_column_of_another_row() {
        let sealing = sealing(UnsealedSecrets::Refused);
        let stored = Purpose::of(Components::Config, &row())
            .scope(|| sealing.seal(SECRET))
            .unwrap();
        let another_row = Purpose::of(Components::Config, &row()).scope(|| sealing.open(&stored));
        assert!(matches!(another_row, Some(Err(_))), "{another_row:?}");
    }

    #[test]
    fn secrets_sealed_in_the_earlier_format_open_and_count_as_stale() {
        let sealing = sealing(UnsealedSecrets::Refused);
        let stored = sealed_for_the_tenant_only(&sealing, SECRET);
        assert_eq!(
            Purpose::of(Components::Config, &row()).scope(|| sealing.open(&stored)),
            Some(Ok(SECRET.to_owned()))
        );
        assert!(!sealing.is_newest(&stored));
    }

    #[test]
    fn unsealed_secrets_are_refused_unless_accepted() {
        let refused = sealing(UnsealedSecrets::Refused).open(SECRET);
        assert!(matches!(refused, Some(Err(_))), "{refused:?}");
        assert_eq!(sealing(UnsealedSecrets::Accepted).open(SECRET), None);
    }
}
