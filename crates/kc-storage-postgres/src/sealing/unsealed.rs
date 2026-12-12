use kc_model::SealingError;

/// What a store that seals secrets does with a stored secret that is not sealed.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum UnsealedSecrets {
    /// Reading it fails: a value written past the store is not taken for a secret.
    #[default]
    Refused,
    /// It is read, with a warning, and sealed when its row is written next: for a database
    /// that held secrets before it got a key encryption key.
    Accepted,
}

impl UnsealedSecrets {
    /// Why a stored secret that is not sealed is not read; `None` when it is.
    pub(super) fn read(self) -> Option<SealingError> {
        match self {
            Self::Refused => Some(SealingError::new(
                "the stored secret is not sealed, and unsealed secrets are not accepted",
            )),
            Self::Accepted => {
                tracing::warn!(
                    "read a stored secret that is not sealed; it is sealed when its row is \
                     written next"
                );
                None
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_accepted_unsealed_secrets_are_read() {
        assert!(UnsealedSecrets::default().read().is_some());
        assert_eq!(UnsealedSecrets::Accepted.read(), None);
    }
}
