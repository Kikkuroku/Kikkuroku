//! Instants and what moves them.

use std::fmt;
use std::ops::{Add, Sub};
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer, de};
use time::format_description::well_known::Rfc3339;
use time::{Date, Month, OffsetDateTime, Time, UtcDateTime, UtcOffset};

pub use time::Duration as TimeDelta;

const YEAR_DIGITS: usize = 4;
const NANOS_PER_MICRO: u32 = 1_000;
const NANOS_PER_MILLI: u32 = 1_000_000;
const NANOS_PER_MILLI_WIDE: i128 = 1_000_000;

/// An instant in UTC, to the nanosecond, from the year -9999 to 9999. Moving it stops at the
/// ends of that range. Its text is RFC 3339.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Timestamp(UtcDateTime);

/// A text is no RFC 3339 instant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidTimestamp;

impl fmt::Display for InvalidTimestamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("not an RFC 3339 instant")
    }
}

impl std::error::Error for InvalidTimestamp {}

impl Timestamp {
    pub const MIN: Self = Self(UtcDateTime::MIN);
    pub const MAX: Self = Self(UtcDateTime::MAX);
    pub const UNIX_EPOCH: Self = Self(UtcDateTime::UNIX_EPOCH);

    #[must_use]
    pub fn now() -> Self {
        Self(UtcDateTime::now())
    }

    /// The start of `date`.
    #[must_use]
    pub const fn midnight(date: Date) -> Self {
        Self(UtcDateTime::new(date, Time::MIDNIGHT))
    }

    /// `None` outside the range.
    #[must_use]
    pub fn from_unix_seconds(seconds: i64) -> Option<Self> {
        UtcDateTime::from_unix_timestamp(seconds).ok().map(Self)
    }

    /// `None` outside the range.
    #[must_use]
    pub fn from_unix_millis(millis: i64) -> Option<Self> {
        i128::from(millis)
            .checked_mul(NANOS_PER_MILLI_WIDE)
            .and_then(|nanos| UtcDateTime::from_unix_timestamp_nanos(nanos).ok())
            .map(Self)
    }

    /// The whole seconds since the Unix epoch, rounded down.
    #[must_use]
    pub const fn unix_seconds(self) -> i64 {
        self.0.unix_timestamp()
    }

    /// The whole milliseconds since the Unix epoch, rounded down.
    #[must_use]
    pub fn unix_millis(self) -> i64 {
        let millis = self
            .0
            .unix_timestamp_nanos()
            .div_euclid(NANOS_PER_MILLI_WIDE);
        i64::try_from(millis).unwrap_or(i64::MAX)
    }

    #[must_use]
    pub const fn date(self) -> Date {
        self.0.date()
    }

    /// The time of day.
    #[must_use]
    pub const fn time(self) -> Time {
        self.0.time()
    }

    /// The second this instant is in.
    #[must_use]
    pub const fn whole_second(self) -> Self {
        Self(self.0.truncate_to_second())
    }

    /// `pattern` with `%Y`, `%m`, `%d`, `%H`, `%M` and `%S` replaced as `strftime` does.
    #[must_use]
    pub fn written_as(self, pattern: &str) -> String {
        let (year, month, day) = self.0.to_calendar_date();
        let (hour, minute, second) = self.0.as_hms();
        [
            ("%Y", format!("{year:04}")),
            ("%m", format!("{:02}", u8::from(month))),
            ("%d", format!("{day:02}")),
            ("%H", format!("{hour:02}")),
            ("%M", format!("{minute:02}")),
            ("%S", format!("{second:02}")),
        ]
        .iter()
        .fold(pattern.to_owned(), |text, (field, value)| {
            text.replace(field, value)
        })
    }

    /// `None` outside the range.
    #[must_use]
    pub const fn checked_add(self, by: TimeDelta) -> Option<Self> {
        match self.0.checked_add(by) {
            Some(at) => Some(Self(at)),
            None => None,
        }
    }

    /// `None` outside the range.
    #[must_use]
    pub const fn checked_sub(self, by: TimeDelta) -> Option<Self> {
        match self.0.checked_sub(by) {
            Some(at) => Some(Self(at)),
            None => None,
        }
    }

    #[must_use]
    pub const fn saturating_add(self, by: TimeDelta) -> Self {
        Self(self.0.saturating_add(by))
    }

    #[must_use]
    pub const fn saturating_sub(self, by: TimeDelta) -> Self {
        Self(self.0.saturating_sub(by))
    }

    /// The time from `earlier` to this instant, negative when `earlier` is later.
    #[must_use]
    #[expect(
        clippy::arithmetic_side_effects,
        reason = "instants are at most 20,000 years apart, far less than a duration holds"
    )]
    pub fn signed_duration_since(self, earlier: Self) -> TimeDelta {
        self.0 - earlier.0
    }
}

impl Add<TimeDelta> for Timestamp {
    type Output = Self;

    fn add(self, by: TimeDelta) -> Self {
        self.saturating_add(by)
    }
}

impl Sub<TimeDelta> for Timestamp {
    type Output = Self;

    fn sub(self, by: TimeDelta) -> Self {
        self.saturating_sub(by)
    }
}

impl Sub for Timestamp {
    type Output = TimeDelta;

    fn sub(self, earlier: Self) -> TimeDelta {
        self.signed_duration_since(earlier)
    }
}

impl From<OffsetDateTime> for Timestamp {
    /// Stops at the ends of the range where UTC would leave it.
    fn from(at: OffsetDateTime) -> Self {
        at.checked_to_utc().map_or_else(
            || {
                if at.offset().is_negative() {
                    Self::MAX
                } else {
                    Self::MIN
                }
            },
            Self,
        )
    }
}

impl From<Timestamp> for OffsetDateTime {
    fn from(at: Timestamp) -> Self {
        at.0.to_offset(UtcOffset::UTC)
    }
}

/// As few fraction digits as the instant needs: none, or three, six or nine.
impl fmt::Display for Timestamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (year, month, day) = self.0.to_calendar_date();
        let (hour, minute, second, nanos) = self.0.as_hms_nano();
        let month = u8::from(month);
        write!(
            f,
            "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}"
        )?;
        match nanos {
            0 => Ok(()),
            nanos if nanos.is_multiple_of(NANOS_PER_MILLI) => {
                write!(f, ".{:03}", nanos / NANOS_PER_MILLI)
            }
            nanos if nanos.is_multiple_of(NANOS_PER_MICRO) => {
                write!(f, ".{:06}", nanos / NANOS_PER_MICRO)
            }
            nanos => write!(f, ".{nanos:09}"),
        }?;
        f.write_str("Z")
    }
}

/// Whether `text` is an instant of a year with more than four digits, which ISO 8601 writes
/// with a sign.
fn after_the_range(text: &str) -> bool {
    text.strip_prefix('+')
        .and_then(|text| text.split_once('-'))
        .is_some_and(|(year, _)| {
            year.len() > YEAR_DIGITS && year.bytes().all(|digit| digit.is_ascii_digit())
        })
}

/// Later years than the range holds, written with a sign, are its end.
impl FromStr for Timestamp {
    type Err = InvalidTimestamp;

    fn from_str(text: &str) -> Result<Self, InvalidTimestamp> {
        OffsetDateTime::parse(text, &Rfc3339)
            .map(Self::from)
            .ok()
            .or_else(|| after_the_range(text).then_some(Self::MAX))
            .ok_or(InvalidTimestamp)
    }
}

impl Serialize for Timestamp {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Timestamp {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Rfc3339Text;

        impl de::Visitor<'_> for Rfc3339Text {
            type Value = Timestamp;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an RFC 3339 instant")
            }

            fn visit_str<E: de::Error>(self, text: &str) -> Result<Timestamp, E> {
                text.parse().map_err(E::custom)
            }
        }

        deserializer.deserialize_str(Rfc3339Text)
    }
}

#[cfg(feature = "openapi")]
impl schemars::JsonSchema for Timestamp {
    fn inline_schema() -> bool {
        true
    }

    fn schema_name() -> std::borrow::Cow<'static, str> {
        "DateTime".into()
    }

    fn json_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({"type": "string", "format": "date-time"})
    }
}

/// The date `text` writes as `YYYY-MM-DD`.
#[must_use]
pub fn calendar_date(text: &str) -> Option<Date> {
    let mut parts = text.split('-');
    let (year, month, day) = (parts.next()?, parts.next()?, parts.next()?);
    let month = Month::try_from(month.parse::<u8>().ok()?).ok()?;
    Date::from_calendar_date(year.parse().ok()?, month, day.parse().ok()?)
        .ok()
        .filter(|date| date.to_string() == text)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(text: &str) -> Timestamp {
        text.parse().unwrap()
    }

    #[test]
    fn instants_stop_at_the_ends_of_time() {
        let now = Timestamp::now();
        assert_eq!(now.saturating_add(TimeDelta::MAX), Timestamp::MAX);
        assert_eq!(now.saturating_sub(TimeDelta::MAX), Timestamp::MIN);
        assert_eq!(now.saturating_add(TimeDelta::MIN), Timestamp::MIN);
        assert_eq!(now.saturating_sub(TimeDelta::MIN), Timestamp::MAX);
        assert_eq!(Timestamp::MAX.checked_add(TimeDelta::SECOND), None);
        assert_eq!(at("9999-12-31T23:59:59-01:00"), Timestamp::MAX);
    }

    #[test]
    fn text_is_rfc_3339_with_as_many_digits_as_needed() {
        for text in [
            "2026-11-06T13:00:00Z",
            "2026-11-06T13:00:00.500Z",
            "2026-11-06T13:00:00.000250Z",
            "2026-11-06T13:00:00.000000001Z",
            "0001-01-01T00:00:00Z",
        ] {
            assert_eq!(at(text).to_string(), text);
            let json = serde_json::to_string(&at(text)).unwrap();
            assert_eq!(serde_json::from_str::<Timestamp>(&json).unwrap(), at(text));
        }
        assert_eq!(
            at("2026-11-06T15:00:00+02:00"),
            at("2026-11-06T13:00:00.0Z")
        );
        assert_eq!(at("+262142-12-31T23:59:59.999999999Z"), Timestamp::MAX);
        for text in [
            "",
            "2026-11-06",
            "2026-11-06T13:00:00",
            "2026-13-06T13:00:00Z",
        ] {
            assert_eq!(text.parse::<Timestamp>(), Err(InvalidTimestamp));
        }
    }

    #[test]
    fn patterns_write_the_fields_of_an_instant() {
        let at = at("2026-01-02T03:04:05.678Z");
        assert_eq!(at.written_as("%Y%m%dT%H%M%S.0Z"), "20260102T030405.0Z");
        assert_eq!(at.whole_second().to_string(), "2026-01-02T03:04:05Z");
    }

    #[test]
    fn unix_time_rounds_down() {
        let before = Timestamp::UNIX_EPOCH - TimeDelta::microseconds(1_500);
        assert_eq!((before.unix_seconds(), before.unix_millis()), (-1, -2));
        assert_eq!(
            Timestamp::from_unix_millis(1_500).unwrap().unix_seconds(),
            1
        );
        assert_eq!(Timestamp::from_unix_seconds(i64::MAX), None);
        assert_eq!(Timestamp::from_unix_millis(i64::MAX), None);
    }

    #[test]
    fn dates_are_written_in_full() {
        assert_eq!(
            calendar_date("2026-02-28").map(Timestamp::midnight),
            Some(at("2026-02-28T00:00:00Z"))
        );
        for text in ["2026-2-28", "2026-02-29", "2026-02-28-1", "+2026-02-28", ""] {
            assert_eq!(calendar_date(text), None, "{text}");
        }
    }
}
