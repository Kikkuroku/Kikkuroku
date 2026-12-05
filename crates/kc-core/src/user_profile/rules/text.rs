use std::sync::LazyLock;

use kc_model::{Length, Range, Rule};
use regex::Regex;

use crate::pattern::{Pattern, profile_pattern};
use crate::user_profile::error::FieldErrorKind;
use crate::user_profile::vocabulary::{character, pattern};

/// `None` only if the pattern does not compile, which the tests rule out; nothing matches it.
static USERNAME_SCRIPTS: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(pattern::USERNAME_SCRIPTS).ok());

/// Whether `pattern` compiled and matches `value`.
pub(super) fn matches(pattern: &LazyLock<Option<Regex>>, value: &str) -> bool {
    pattern.as_ref().is_some_and(|regex| regex.is_match(value))
}

pub(super) struct LengthRule {
    min: Option<u32>,
    max: Option<u32>,
}

impl LengthRule {
    pub(super) const fn new(min: Option<u32>, max: Option<u32>) -> Self {
        Self { min, max }
    }
}

impl Rule<str> for LengthRule {
    type Broken = FieldErrorKind;

    fn check(&self, value: &str) -> Result<(), FieldErrorKind> {
        let widened = |bound: u32| usize::try_from(bound).unwrap_or(usize::MAX);
        Length::new(Range::new(self.min.map(widened), self.max.map(widened)))
            .check(value.trim())
            .map_err(|_| FieldErrorKind::Length {
                min: self.min,
                max: self.max,
            })
    }
}

/// The whole value has to match; an invalid pattern, or one over the limits of
/// [`profile_pattern`], rejects every value.
pub(super) struct PatternRule<'a> {
    regex: Option<Pattern>,
    pattern: &'a str,
    message: Option<&'a str>,
}

impl<'a> PatternRule<'a> {
    pub(super) fn new(pattern: &'a str, message: Option<&'a str>) -> Self {
        Self {
            regex: profile_pattern(pattern).ok(),
            pattern,
            message,
        }
    }
}

impl Rule<str> for PatternRule<'_> {
    type Broken = FieldErrorKind;

    fn check(&self, value: &str) -> Result<(), FieldErrorKind> {
        reject_if(
            !self
                .regex
                .as_ref()
                .is_some_and(|regex| regex.is_match(value)),
            FieldErrorKind::Pattern {
                pattern: self.pattern.to_owned(),
                message: self.message.map(str::to_owned),
            },
        )
    }
}

pub(super) struct OptionsRule<'a> {
    options: &'a [String],
}

impl<'a> OptionsRule<'a> {
    pub(super) const fn new(options: &'a [String]) -> Self {
        Self { options }
    }
}

impl Rule<str> for OptionsRule<'_> {
    type Broken = FieldErrorKind;

    fn check(&self, value: &str) -> Result<(), FieldErrorKind> {
        reject_if(
            !self.options.iter().any(|option| option == value),
            FieldErrorKind::NotAnOption,
        )
    }
}

pub(super) struct PersonNameRule;

impl Rule<str> for PersonNameRule {
    type Broken = FieldErrorKind;

    fn check(&self, value: &str) -> Result<(), FieldErrorKind> {
        reject_if(
            value.chars().any(|c| {
                c.is_ascii_control()
                    || character::VERTICAL_WHITESPACE.contains(&c)
                    || character::PERSON_NAME_PROHIBITED.contains(&c)
            }),
            FieldErrorKind::PersonNameCharacters,
        )
    }
}

pub(super) struct UsernameCharactersRule;

impl Rule<str> for UsernameCharactersRule {
    type Broken = FieldErrorKind;

    fn check(&self, value: &str) -> Result<(), FieldErrorKind> {
        reject_if(
            value.chars().any(|c| {
                c.is_control() || c.is_whitespace() || character::USERNAME_PROHIBITED.contains(&c)
            }),
            FieldErrorKind::UsernameCharacters,
        )
    }
}

/// Rejects usernames mixing in other scripts, which could imitate Latin letters.
pub(super) struct UsernameScriptRule;

impl Rule<str> for UsernameScriptRule {
    type Broken = FieldErrorKind;

    fn check(&self, value: &str) -> Result<(), FieldErrorKind> {
        reject_if(
            !matches(&USERNAME_SCRIPTS, value),
            FieldErrorKind::UsernameCharacters,
        )
    }
}

pub(super) fn reject_if(rejected: bool, kind: FieldErrorKind) -> Result<(), FieldErrorKind> {
    if rejected { Err(kind) } else { Ok(()) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::user_profile::ValueRule;

    fn rejected(rule: &dyn ValueRule, value: &str) -> bool {
        rule.check(value).is_err()
    }

    #[test]
    fn the_username_pattern_compiles() {
        assert!(USERNAME_SCRIPTS.is_some());
    }

    #[test]
    fn length_counts_trimmed_characters() {
        let rule = LengthRule::new(Some(2), Some(4));
        assert!(rejected(&rule, "a"));
        assert!(rejected(&rule, " a  "));
        assert!(!rejected(&rule, "ab"));
        assert!(!rejected(&rule, "  żółw "));
        assert!(rejected(&rule, "abcde"));
        assert_eq!(
            rule.check("abcde"),
            Err(FieldErrorKind::Length {
                min: Some(2),
                max: Some(4)
            })
        );
        assert!(!rejected(&LengthRule::new(None, None), ""));
    }

    #[test]
    fn patterns_match_whole_values() {
        let rule = PatternRule::new("[a-z]+", None);
        assert!(!rejected(&rule, "abc"));
        assert!(rejected(&rule, "abc1"));
        assert!(rejected(&rule, "1abc"));
        assert_eq!(
            PatternRule::new("a|b", Some("custom")).check("ab"),
            Err(FieldErrorKind::Pattern {
                pattern: "a|b".to_owned(),
                message: Some("custom".to_owned())
            })
        );
        assert!(!rejected(&PatternRule::new("a|b", None), "b"));
        assert!(rejected(&PatternRule::new("(", None), "("));
    }

    #[test]
    fn patterns_over_the_limits_reject_every_value() {
        let long = "a".repeat(crate::MAX_PATTERN_CHARS + 1);
        assert!(rejected(&PatternRule::new(&long, None), &long));
        assert!(!rejected(
            &PatternRule::new(r"[\pL '-]{2,100}", None),
            "Zoë"
        ));
    }

    #[test]
    fn options_are_exact() {
        let options = ["it".to_owned(), "sales".to_owned()];
        let rule = OptionsRule::new(&options);
        assert!(!rejected(&rule, "it"));
        assert!(rejected(&rule, "IT"));
        assert!(rejected(&rule, "marketing"));
        assert!(rejected(&OptionsRule::new(&[]), "it"));
    }

    #[test]
    fn person_names_reject_markup_and_controls() {
        for good in [
            "Jane",
            "Mary-Jane O'Neil",
            "José María",
            "D'Artagnan, Jr.",
            "李",
        ] {
            assert!(!rejected(&PersonNameRule, good), "{good:?} rejected");
        }
        for bad in [
            "<script>",
            "a&b",
            "x\ny",
            "tab\there",
            "50%",
            "a/b",
            "{x}",
            "a\u{2028}b",
        ] {
            assert_eq!(
                PersonNameRule.check(bad),
                Err(FieldErrorKind::PersonNameCharacters),
                "{bad:?} accepted"
            );
        }
    }

    #[test]
    fn usernames_reject_whitespace_and_punctuation() {
        for good in [
            "jane",
            "jane.doe",
            "jane_doe-1",
            "jane@example.com",
            "żaneta",
        ] {
            assert!(
                !rejected(&UsernameCharactersRule, good),
                "{good:?} rejected"
            );
        }
        for bad in [
            "jane doe", "jane:doe", "jane,doe", "it's", "a`b", "x\u{a0}y", "a\u{0}",
        ] {
            assert_eq!(
                UsernameCharactersRule.check(bad),
                Err(FieldErrorKind::UsernameCharacters),
                "{bad:?} accepted"
            );
        }
    }

    #[test]
    fn usernames_stay_in_latin_and_common_scripts() {
        for good in ["paypal", "jane.doe-42", "żółć", "user@example.com"] {
            assert!(!rejected(&UsernameScriptRule, good), "{good:?} rejected");
        }
        for bad in ["pаypal", "ελλάδα", "用户", "e\u{301}"] {
            assert_eq!(
                UsernameScriptRule.check(bad),
                Err(FieldErrorKind::UsernameCharacters),
                "{bad:?} accepted"
            );
        }
    }
}
