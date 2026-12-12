use std::time::Duration;

use chrono::{DateTime, TimeDelta, Utc};
use kc_model::{
    Realm, RealmContext, SaturatingTime, SingleUseEntry, StatusChecks, Timestamp, User, UserId,
};
use kc_storage::TenantTransaction;

use crate::error::{FederationErrorKind, FederationResult};

use super::Federations;
use super::status::DirectoryStatus;

/// The single-use entry remembering a user's re-checks: `federation-status:<user>`, holding
/// when the provider was last asked and when it last confirmed the user.
mod vocabulary {
    pub(super) const PREFIX: &str = "federation-status";
    pub(super) const SEPARATOR: &str = ":";
    pub(super) const CHECKED: &str = "checked";
    pub(super) const CONFIRMED: &str = "confirmed";
}

/// When a user's provider was last asked about them, and when it last confirmed them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Record {
    checked: Timestamp,
    confirmed: Timestamp,
}

impl Record {
    fn of(entry: &SingleUseEntry) -> Option<Self> {
        let time = |name: &str| {
            entry
                .value
                .get(name)
                .and_then(|written| DateTime::parse_from_rfc3339(written).ok())
                .map(|time| time.with_timezone(&Utc))
        };
        Some(Self {
            checked: time(vocabulary::CHECKED)?,
            confirmed: time(vocabulary::CONFIRMED)?,
        })
    }

    /// The entry that keeps the record for as long as either time counts.
    fn entry(self, realm: RealmContext, key: String, checks: StatusChecks) -> SingleUseEntry {
        let expires = self
            .checked
            .saturating_add(delta(checks.recheck))
            .max(self.confirmed.saturating_add(delta(checks.grace)));
        SingleUseEntry::new(realm, key, expires)
            .with(vocabulary::CHECKED, self.checked.to_rfc3339())
            .with(vocabulary::CONFIRMED, self.confirmed.to_rfc3339())
    }
}

fn delta(duration: Duration) -> TimeDelta {
    TimeDelta::from_std(duration).unwrap_or(TimeDelta::MAX)
}

fn key(user: UserId) -> String {
    [vocabulary::PREFIX, &user.to_string()].join(vocabulary::SEPARATOR)
}

/// Whether the provider is to be asked again at `now`: never asked, or not within `every`.
fn due(record: Option<Record>, now: Timestamp, every: Duration) -> bool {
    record.is_none_or(|record| now.signed_duration_since(record.checked) >= delta(every))
}

/// What is remembered of a re-check at `now` that did not reach the provider, while its last
/// confirmation still stands: for `grace` after it. None once it no longer does, and for a
/// user it never confirmed.
fn unreachable(record: Option<Record>, now: Timestamp, grace: Duration) -> Option<Record> {
    record
        .filter(|record| now.signed_duration_since(record.confirmed) < delta(grace))
        .map(|record| Record {
            checked: now,
            ..record
        })
}

impl Federations {
    /// Whether `user` may go on using their sessions and tokens at `now`. Their provider is
    /// asked at most once per its re-check period, which the realm's single-use entries
    /// remember for every instance. A user it has disabled, locked or no longer has loses
    /// their sessions, offline ones included, and the tokens issued so far, in `tx`: the
    /// caller commits it also when it refuses what the user asked for. While the provider
    /// cannot be reached its last confirmation stands for its grace period; after it, and for
    /// a user it never confirmed, the answer is no, and nothing is revoked. Users no provider
    /// is asked about may go on.
    pub async fn recheck(
        &self,
        tx: &dyn TenantTransaction,
        realm: &Realm,
        user: &User,
        now: Timestamp,
    ) -> FederationResult<bool> {
        let Some(asked) = self.asked(tx, realm, user).await? else {
            return Ok(true);
        };
        let checks = asked.provider.settings.status;
        let (context, key) = (realm.context(), key(user.id));
        let record = tx
            .single_use()
            .get(context, &key, now)
            .await?
            .as_ref()
            .and_then(Record::of);
        if !due(record, now, checks.recheck) {
            return Ok(true);
        }
        let (remembered, may) = {
            match asked.status().await {
                Ok(DirectoryStatus::Active) => (
                    Some(Record {
                        checked: now,
                        confirmed: now,
                    }),
                    true,
                ),
                Ok(status) => {
                    revoked(tx, realm, user, status, now).await?;
                    (None, false)
                }
                Err(err) if err.kind() == FederationErrorKind::Unavailable => {
                    let standing = unreachable(record, now, checks.grace);
                    tracing::warn!(
                        provider = %asked.provider.component.name,
                        user = %user.id,
                        kept = standing.is_some(),
                        error = %err,
                        "user federation provider unavailable for a status re-check"
                    );
                    (standing, standing.is_some())
                }
                Err(err) => return Err(err),
            }
        };
        tx.single_use().take(context, &key, now).await?;
        if let Some(record) = remembered {
            tx.single_use()
                .put_if_absent(record.entry(context, key, checks), now)
                .await?;
        }
        Ok(may)
    }
}

/// Ends what `user` holds, their provider saying `status` of them: their sessions, and the
/// tokens issued before `now`; a user the provider no longer has is deleted, as a refresh
/// does.
async fn revoked(
    tx: &dyn TenantTransaction,
    realm: &Realm,
    user: &User,
    status: DirectoryStatus,
    now: Timestamp,
) -> FederationResult<()> {
    let context = realm.context();
    tx.user_sessions()
        .delete_for_user(context, user.id, None)
        .await?;
    if status == DirectoryStatus::Gone {
        tx.users().delete(context, user.id).await?;
    } else {
        tx.users()
            .update(User {
                enabled: false,
                revoked_before: Some(now),
                ..user.clone()
            })
            .await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const EVERY: Duration = Duration::from_secs(300);
    const GRACE: Duration = Duration::from_secs(900);

    fn at(seconds: i64) -> Timestamp {
        DateTime::from_timestamp(1_800_000_000 + seconds, 0).unwrap()
    }

    #[test]
    fn providers_are_asked_once_per_period() {
        let asked = Some(Record {
            checked: at(0),
            confirmed: at(0),
        });
        assert!(due(None, at(0), EVERY), "never asked");
        assert!(!due(asked, at(299), EVERY));
        assert!(due(asked, at(300), EVERY));
    }

    #[test]
    fn the_last_confirmation_stands_for_the_grace_period() {
        let confirmed = Some(Record {
            checked: at(0),
            confirmed: at(0),
        });
        let standing = unreachable(confirmed, at(300), GRACE);
        assert_eq!(
            standing,
            Some(Record {
                checked: at(300),
                confirmed: at(0)
            }),
            "a failed re-check confirms nothing"
        );
        assert_eq!(unreachable(standing, at(900), GRACE), None);
        assert_eq!(
            unreachable(None, at(0), GRACE),
            None,
            "a user never confirmed has no confirmation to stand on"
        );
    }

    #[test]
    fn records_are_kept_while_they_count() {
        let realm = kc_model::TenantContext::new(kc_model::TenantId::generate())
            .realm(kc_model::RealmId::generate());
        let record = Record {
            checked: at(300),
            confirmed: at(0),
        };
        let checks = StatusChecks {
            recheck: EVERY,
            grace: GRACE,
        };
        let entry = record.entry(realm, key(UserId::generate()), checks);
        assert_eq!(entry.expires_at, at(900));
        assert_eq!(Record::of(&entry), Some(record));
    }
}
