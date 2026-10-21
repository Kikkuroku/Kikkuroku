use lettre::transport::smtp::Error as SmtpError;

use crate::error::{EmailError, EmailErrorKind};

type Test = fn(&SmtpError) -> bool;

/// First match wins: a timeout or TLS failure is reported as such even when it surfaced as a
/// connection error.
const CLASSES: [(Test, EmailErrorKind); 6] = [
    (SmtpError::is_timeout, EmailErrorKind::Timeout),
    (SmtpError::is_tls, EmailErrorKind::Tls),
    (SmtpError::is_permanent, EmailErrorKind::Rejected),
    (SmtpError::is_transient, EmailErrorKind::Unavailable),
    (SmtpError::is_client, EmailErrorKind::Unsupported),
    (SmtpError::is_response, EmailErrorKind::Protocol),
];

pub(super) fn classify(err: SmtpError) -> EmailError {
    let kind = CLASSES
        .iter()
        .find(|(applies, _)| applies(&err))
        .map_or(EmailErrorKind::Unavailable, |(_, kind)| *kind);
    EmailError::new(kind, err)
}
