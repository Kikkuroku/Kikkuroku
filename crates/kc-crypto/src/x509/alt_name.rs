use std::net::IpAddr;

use x509_parser::extensions::GeneralName;

use crate::x509::error::{X509Error, X509Result};

/// A subject alternative name (RFC 5280 section 4.2.1.6) of the kinds RFC 8705 matches
/// clients by. Values are as encoded; their syntax is not checked.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum SubjectAltName {
    Dns(String),
    Uri(String),
    Email(String),
    Ip(IpAddr),
}

impl SubjectAltName {
    /// `None` for the other kinds of names; an address of neither four nor sixteen bytes and
    /// undecodable text are malformed.
    pub(crate) fn from_general_name(name: &GeneralName<'_>) -> Option<X509Result<Self>> {
        match name {
            GeneralName::DNSName(dns) => Some(Ok(Self::Dns((*dns).to_owned()))),
            GeneralName::URI(uri) => Some(Ok(Self::Uri((*uri).to_owned()))),
            GeneralName::RFC822Name(email) => Some(Ok(Self::Email((*email).to_owned()))),
            GeneralName::IPAddress(address) => Some(ip_address(address).map(Self::Ip)),
            GeneralName::Invalid(..) => Some(Err(X509Error::malformed())),
            _ => None,
        }
    }
}

fn ip_address(bytes: &[u8]) -> X509Result<IpAddr> {
    <[u8; 4]>::try_from(bytes)
        .map(IpAddr::from)
        .or_else(|_| <[u8; 16]>::try_from(bytes).map(IpAddr::from))
        .map_err(|_| X509Error::malformed())
}
