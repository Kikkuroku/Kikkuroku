use std::collections::BTreeMap;

use kc_model::vocabulary::attribute;
use kc_model::{Email, NotBlank, Rule, User, UserEmail, Username};

use super::access::is_identity;
use super::error::{FieldError, FieldErrorKind};

/// Attributes stored as fields of [`User`] rather than in its attribute map.
pub(crate) const ROOT_ATTRIBUTES: [&str; 4] = [
    attribute::USERNAME,
    attribute::EMAIL,
    attribute::FIRST_NAME,
    attribute::LAST_NAME,
];

/// Blank values are dropped; usernames and e-mail addresses are trimmed and lower-cased.
pub(crate) fn normalize(name: &str, values: &[String]) -> Vec<String> {
    values
        .iter()
        .filter(|value| NotBlank.keeps(value.as_str()))
        .map(|value| {
            if is_identity(name) {
                value.trim().to_lowercase()
            } else {
                value.clone()
            }
        })
        .collect()
}

pub(crate) fn current_values(user: &User, name: &str) -> Vec<String> {
    match name {
        attribute::USERNAME => vec![user.username.to_string()],
        attribute::EMAIL => user
            .email_address()
            .map(Email::to_string)
            .into_iter()
            .collect(),
        attribute::FIRST_NAME => user.first_name.iter().cloned().collect(),
        attribute::LAST_NAME => user.last_name.iter().cloned().collect(),
        _ => user.attributes.get(name).cloned().unwrap_or_default(),
    }
}

/// Equal regardless of order.
pub(crate) fn same_values(left: &[String], right: &[String]) -> bool {
    let counts = |values: &[String]| -> BTreeMap<String, usize> {
        values
            .iter()
            .map(|value| {
                let count = values.iter().filter(|other| *other == value).count();
                (value.clone(), count)
            })
            .collect()
    };
    left.len() == right.len() && counts(left) == counts(right)
}

/// `user` with `name` set to `values`; an empty list clears the attribute.
pub(crate) fn apply(
    user: User,
    name: &str,
    values: Vec<String>,
    keep_email_verified: bool,
) -> Result<User, FieldError> {
    let first = values.first().cloned();
    match name {
        attribute::USERNAME => first
            .as_deref()
            .and_then(|value| Username::parse(value).ok())
            .map(|username| User { username, ..user })
            .ok_or_else(|| FieldError::new(name, FieldErrorKind::Required)),
        attribute::EMAIL => first
            .map(|value| {
                Email::parse(&value).map(|address| UserEmail {
                    verified: keep_email_verified
                        && user.email.as_ref().is_some_and(|email| email.verified),
                    address,
                })
            })
            .transpose()
            .map(|email| User { email, ..user })
            .map_err(|_| FieldError::new(name, FieldErrorKind::Email)),
        attribute::FIRST_NAME => Ok(User {
            first_name: first,
            ..user
        }),
        attribute::LAST_NAME => Ok(User {
            last_name: first,
            ..user
        }),
        _ => Ok(User {
            attributes: user
                .attributes
                .into_iter()
                .filter(|(existing, _)| existing != name)
                .chain((!values.is_empty()).then(|| (name.to_owned(), values)))
                .collect(),
            ..user
        }),
    }
}

/// Errors from the value types usernames and e-mail addresses are stored as.
pub(crate) fn identity_errors(name: &str, values: &[String]) -> Vec<FieldErrorKind> {
    values
        .iter()
        .filter_map(|value| match name {
            attribute::USERNAME => Username::parse(value)
                .err()
                .map(|_| FieldErrorKind::UsernameCharacters),
            attribute::EMAIL => Email::parse(value).err().map(|_| FieldErrorKind::Email),
            _ => None,
        })
        .take(1)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn strings(values: &[&str]) -> Vec<String> {
        values.iter().map(|value| (*value).to_owned()).collect()
    }

    #[test]
    fn values_compare_as_multisets() {
        assert!(same_values(&strings(&["a", "b"]), &strings(&["b", "a"])));
        assert!(same_values(&[], &[]));
        assert!(!same_values(
            &strings(&["a", "a", "b"]),
            &strings(&["a", "b", "b"])
        ));
        assert!(!same_values(&strings(&["a"]), &strings(&["a", "a"])));
    }

    #[test]
    fn blank_values_are_dropped_and_identities_lowered() {
        let submitted = strings(&[" Jane@Example.com ", "  ", ""]);
        assert_eq!(
            normalize(attribute::EMAIL, &submitted),
            ["jane@example.com"]
        );
        assert_eq!(
            normalize(attribute::FIRST_NAME, &strings(&[" Jane ", "\t"])),
            [" Jane "]
        );
    }
}
