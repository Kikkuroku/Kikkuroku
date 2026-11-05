use std::fmt;

/// Why a component could not be pulled; a transient failure may pass on a later attempt.
#[derive(Debug)]
pub(super) struct PullError {
    transient: bool,
    message: String,
}

impl PullError {
    pub(super) fn permanent(message: impl Into<String>) -> Self {
        Self {
            transient: false,
            message: message.into(),
        }
    }

    pub(super) fn transient(message: impl Into<String>) -> Self {
        Self {
            transient: true,
            message: message.into(),
        }
    }

    pub(super) fn is_transient(&self) -> bool {
        self.transient
    }
}

impl fmt::Display for PullError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}
