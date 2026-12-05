use crate::params::Params;
use crate::vocabulary::request_form::{PARAMETERS, SIGNED_OBJECT};

/// How an authorization request reached the server.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum RequestForm {
    /// As plain request parameters, which whoever carries the request can change.
    #[default]
    Parameters,
    /// As a request object whose signature verified with the client's keys (RFC 9101).
    SignedObject,
}

impl RequestForm {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Parameters => PARAMETERS,
            Self::SignedObject => SIGNED_OBJECT,
        }
    }

    /// The form a pushed request was kept with; plain parameters when it names none.
    pub fn of_record(kept: Option<&str>) -> Self {
        match kept {
            Some(SIGNED_OBJECT) => Self::SignedObject,
            Some(_) | None => Self::Parameters,
        }
    }
}

/// The parameters of an authorization request and the form they came in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unpacked {
    pub params: Params,
    pub form: RequestForm,
}

impl Unpacked {
    pub(super) const fn plain(params: Params) -> Self {
        Self {
            params,
            form: RequestForm::Parameters,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn forms_round_trip_through_pushed_records() {
        for form in [RequestForm::Parameters, RequestForm::SignedObject] {
            assert_eq!(RequestForm::of_record(Some(form.as_str())), form);
        }
        assert_eq!(RequestForm::of_record(None), RequestForm::Parameters);
        assert_eq!(
            RequestForm::of_record(Some("unknown")),
            RequestForm::Parameters
        );
    }
}
