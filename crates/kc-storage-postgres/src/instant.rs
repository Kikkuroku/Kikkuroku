use kc_model::{TimeDelta, Timestamp};
use sqlx::error::BoxDynError;
use sqlx::postgres::{PgTypeInfo, PgValueFormat, PgValueRef};
use sqlx::types::time::OffsetDateTime;
use sqlx::{Decode, Postgres, Type};

/// The Unix time of 2000-01-01, which `timestamptz` counts microseconds from.
const EPOCH_SECONDS: i64 = 946_684_800;

/// A `timestamptz`, whose range is wider than [`Timestamp`]'s: later values, `infinity` too,
/// read as the last instant and earlier ones as the first.
#[derive(Debug, Clone, Copy)]
pub(crate) struct StoredInstant(Timestamp);

impl From<StoredInstant> for Timestamp {
    fn from(stored: StoredInstant) -> Self {
        stored.0
    }
}

impl Type<Postgres> for StoredInstant {
    fn type_info() -> PgTypeInfo {
        <OffsetDateTime as Type<Postgres>>::type_info()
    }
}

impl<'r> Decode<'r, Postgres> for StoredInstant {
    fn decode(value: PgValueRef<'r>) -> Result<Self, BoxDynError> {
        match value.format() {
            PgValueFormat::Binary => <i64 as Decode<Postgres>>::decode(value).map(since_epoch),
            PgValueFormat::Text => {
                <OffsetDateTime as Decode<Postgres>>::decode(value).map(Timestamp::from)
            }
        }
        .map(Self)
    }
}

fn since_epoch(micros: i64) -> Timestamp {
    Timestamp::UNIX_EPOCH
        .saturating_add(TimeDelta::seconds(EPOCH_SECONDS))
        .saturating_add(TimeDelta::microseconds(micros))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn values_outside_the_range_are_its_ends() {
        assert_eq!(since_epoch(1).to_string(), "2000-01-01T00:00:00.000001Z");
        assert_eq!(since_epoch(i64::MAX), Timestamp::MAX);
        assert_eq!(since_epoch(i64::MIN), Timestamp::MIN);
    }
}
