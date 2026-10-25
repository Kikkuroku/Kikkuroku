use std::error::Error;
use std::io;

use lettre::transport::smtp::Error as SmtpError;
use lettre::transport::smtp::response::{Category, Severity};

use crate::error::{EmailError, EmailErrorKind};

type Test = fn(&SmtpError) -> bool;

/// First match wins: a timeout or TLS failure is reported as such even when it surfaced as a
/// connection error.
const CLASSES: [(Test, EmailErrorKind); 8] = [
    (SmtpError::is_timeout, EmailErrorKind::Timeout),
    (SmtpError::is_tls, EmailErrorKind::Tls),
    (failed_handshake, EmailErrorKind::Tls),
    (refused_authentication, EmailErrorKind::Unauthenticated),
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

/// `53x` replies: authentication required, too weak or refused (RFC 4954).
fn refused_authentication(err: &SmtpError) -> bool {
    err.status().is_some_and(|code| {
        code.severity == Severity::PermanentNegativeCompletion
            && code.category == Category::Unspecified3
    })
}

/// TLS handshakes `rustls` refused, e.g. for a certificate that does not verify: `lettre`
/// reports them as connection errors over an I/O error of invalid data.
fn failed_handshake(err: &SmtpError) -> bool {
    invalid_data(err.source())
}

/// Whether `cause` or one of its causes is an I/O error of invalid data.
fn invalid_data(cause: Option<&(dyn Error + 'static)>) -> bool {
    cause.is_some_and(|cause| {
        cause
            .downcast_ref::<io::Error>()
            .is_some_and(|io| io.kind() == io::ErrorKind::InvalidData)
            || invalid_data(cause.source())
    })
}
