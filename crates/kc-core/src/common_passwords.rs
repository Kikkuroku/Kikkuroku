//! Passwords too common to accept: about 97 000 of the most used ones, lowercased and sorted
//! (`data/common-passwords.txt`, from `SecLists` and `Pwdb-Public` under the MIT license).

use std::sync::LazyLock;

const LIST: &str = include_str!("../data/common-passwords.txt");

static SORTED: LazyLock<Vec<&'static str>> = LazyLock::new(|| LIST.lines().collect());

/// Whether `password`, whatever its case, is one of the common passwords.
pub(crate) fn is_common(password: &str) -> bool {
    SORTED
        .binary_search(&password.to_lowercase().as_str())
        .is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_list_is_sorted_lowercase_and_finds_common_passwords_in_any_case() {
        assert!(SORTED.windows(2).all(|pair| pair[0] < pair[1]));
        assert!(SORTED.iter().all(|word| word.to_lowercase() == *word));
        for common in ["123456", "password", "Password1", "QWERTYUIOP", "iloveyou"] {
            assert!(is_common(common), "{common}");
        }
        for rare in ["correct horse battery staple", "Str0ng-Pass9", ""] {
            assert!(!is_common(rare), "{rare}");
        }
    }
}
