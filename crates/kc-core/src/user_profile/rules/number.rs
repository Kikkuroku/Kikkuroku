use std::str::FromStr;

use kc_model::realm::FiniteF64;

use super::ValueRule;
use super::text::reject_if;
use crate::user_profile::error::FieldErrorKind;

pub(super) struct IntegerRule {
    min: Option<i64>,
    max: Option<i64>,
}

impl IntegerRule {
    pub(super) const fn new(min: Option<i64>, max: Option<i64>) -> Self {
        Self { min, max }
    }
}

impl ValueRule for IntegerRule {
    fn check(&self, value: &str) -> Result<(), FieldErrorKind> {
        let number: i64 = parse(value)?;
        reject_if(
            !within(number, self.min, self.max),
            FieldErrorKind::IntegerRange {
                min: self.min,
                max: self.max,
            },
        )
    }
}

/// Finite decimal numbers; `NaN` and infinities are not numbers here.
pub(super) struct DoubleRule {
    min: Option<FiniteF64>,
    max: Option<FiniteF64>,
}

impl DoubleRule {
    pub(super) const fn new(min: Option<FiniteF64>, max: Option<FiniteF64>) -> Self {
        Self { min, max }
    }
}

impl ValueRule for DoubleRule {
    fn check(&self, value: &str) -> Result<(), FieldErrorKind> {
        let number = parse(value)
            .ok()
            .and_then(FiniteF64::new)
            .ok_or(FieldErrorKind::Number)?;
        reject_if(
            !within(number, self.min, self.max),
            FieldErrorKind::DoubleRange {
                min: self.min,
                max: self.max,
            },
        )
    }
}

fn parse<T: FromStr>(value: &str) -> Result<T, FieldErrorKind> {
    value.parse().map_err(|_| FieldErrorKind::Number)
}

fn within<T: PartialOrd + Copy>(number: T, min: Option<T>, max: Option<T>) -> bool {
    min.is_none_or(|min| number >= min) && max.is_none_or(|max| number <= max)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn finite(value: f64) -> Option<FiniteF64> {
        FiniteF64::new(value)
    }

    #[test]
    fn integers_are_parsed_and_bounded() {
        let rule = IntegerRule::new(Some(-5), Some(10));
        for good in ["-5", "0", "+7", "10"] {
            assert_eq!(rule.check(good), Ok(()), "{good:?} rejected");
        }
        for bad in ["1.5", "ten", "", " 3", "99999999999999999999"] {
            assert_eq!(
                rule.check(bad),
                Err(FieldErrorKind::Number),
                "{bad:?} accepted"
            );
        }
        let out_of_range = Err(FieldErrorKind::IntegerRange {
            min: Some(-5),
            max: Some(10),
        });
        assert_eq!(rule.check("-6"), out_of_range);
        assert_eq!(rule.check("11"), out_of_range);
        assert_eq!(
            IntegerRule::new(None, None).check(&i64::MIN.to_string()),
            Ok(())
        );
    }

    #[test]
    fn doubles_are_finite_and_bounded() {
        let rule = DoubleRule::new(finite(0.5), finite(2.5));
        for good in ["0.5", "1", "2.5", "1e0", "+2.25"] {
            assert_eq!(rule.check(good), Ok(()), "{good:?} rejected");
        }
        for bad in ["NaN", "inf", "-infinity", "1,5", "x", "1e999"] {
            assert_eq!(
                rule.check(bad),
                Err(FieldErrorKind::Number),
                "{bad:?} accepted"
            );
        }
        assert_eq!(
            rule.check("0.49"),
            Err(FieldErrorKind::DoubleRange {
                min: finite(0.5),
                max: finite(2.5)
            })
        );
        assert!(DoubleRule::new(None, finite(0.0)).check("0.1").is_err());
        assert_eq!(DoubleRule::new(finite(-1.0), None).check("1e300"), Ok(()));
    }
}
