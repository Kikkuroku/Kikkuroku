use super::{FieldPath, Refused, Violation};

/// A check of one value. `Err` says how the value breaks the rule; each caller turns that into
/// its own violation (Keycloak's keys for passwords and profiles, [`super::Invalid`] elsewhere).
pub trait Rule<T: ?Sized> {
    type Broken;

    fn check(&self, value: &T) -> Result<(), Self::Broken>;

    fn keeps(&self, value: &T) -> bool {
        self.check(value).is_ok()
    }

    /// The refusal at `at` that `violation` makes of how `value` breaks the rule, if it does.
    fn refused<V: Violation + 'static>(
        &self,
        value: &T,
        at: impl Into<FieldPath>,
        violation: impl FnOnce(Self::Broken) -> V,
    ) -> Option<Refused>
    where
        Self: Sized,
    {
        self.check(value)
            .err()
            .map(|broken| Refused::new(at, violation(broken)))
    }
}

/// Inclusive bounds of an ordered quantity; either may be open.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Range<T> {
    min: Option<T>,
    max: Option<T>,
}

impl<T> Range<T> {
    pub const fn new(min: Option<T>, max: Option<T>) -> Self {
        Self { min, max }
    }

    pub const fn between(min: T, max: T) -> Self {
        Self::new(Some(min), Some(max))
    }

    pub const fn at_least(min: T) -> Self {
        Self::new(Some(min), None)
    }

    pub const fn at_most(max: T) -> Self {
        Self::new(None, Some(max))
    }
}

impl<T: Copy> Range<T> {
    pub const fn min(&self) -> Option<T> {
        self.min
    }

    pub const fn max(&self) -> Option<T> {
        self.max
    }
}

/// Where a value lies outside a range, with the bound it crosses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutOfRange<T> {
    Below(T),
    Above(T),
}

impl<T> OutOfRange<T> {
    /// The crossed bound.
    pub fn limit(self) -> T {
        match self {
            Self::Below(limit) | Self::Above(limit) => limit,
        }
    }
}

impl<T: PartialOrd + Copy> Rule<T> for Range<T> {
    type Broken = OutOfRange<T>;

    fn check(&self, value: &T) -> Result<(), OutOfRange<T>> {
        match (self.min, self.max) {
            (Some(min), _) if *value < min => Err(OutOfRange::Below(min)),
            (_, Some(max)) if *value > max => Err(OutOfRange::Above(max)),
            _ => Ok(()),
        }
    }
}

/// The number of characters of a text, within a range.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Length(Range<usize>);

impl Length {
    pub const fn new(range: Range<usize>) -> Self {
        Self(range)
    }
}

impl Rule<str> for Length {
    type Broken = OutOfRange<usize>;

    fn check(&self, value: &str) -> Result<(), OutOfRange<usize>> {
        self.0.check(&value.chars().count())
    }
}

/// Text with more than whitespace.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct NotBlank;

/// Text that is empty or whitespace only.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Blank;

impl Rule<str> for NotBlank {
    type Broken = Blank;

    fn check(&self, value: &str) -> Result<(), Blank> {
        if value.trim().is_empty() {
            Err(Blank)
        } else {
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::validation::Invalid;

    #[test]
    fn ranges_name_the_crossed_bound() {
        let range = Range::between(2, 4);
        assert_eq!(range.check(&1), Err(OutOfRange::Below(2)));
        assert_eq!(range.check(&5), Err(OutOfRange::Above(4)));
        assert!(range.keeps(&3));
        assert!(Range::at_least(1).keeps(&u64::MAX));
        assert_eq!(
            Range::at_most(3).check(&4).map_err(OutOfRange::limit),
            Err(3)
        );
    }

    #[test]
    fn lengths_count_characters() {
        let short = Length::new(Range::at_most(3));
        assert!(short.keeps("żół"));
        assert_eq!(short.check("abcd"), Err(OutOfRange::Above(3)));
        let refused = short.refused("abcd", "name", Invalid::length).unwrap();
        assert_eq!(refused.key(), Invalid::TooLong { max: 3 }.key());
        assert_eq!(refused.at().to_string(), "name");
    }

    #[test]
    fn blank_text_is_whitespace_only() {
        assert_eq!(NotBlank.check(" \t"), Err(Blank));
        assert!(NotBlank.keeps(" x "));
    }
}
