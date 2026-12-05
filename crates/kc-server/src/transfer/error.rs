use std::error::Error;
use std::fmt;
use std::io;
use std::path::PathBuf;

use kc_admin_api::AdminError;
use kc_admin_api::transfer::DocumentError;
use kc_storage::StorageError;

/// Why a transfer failed.
#[derive(Debug)]
pub enum TransferError {
    Read(PathBuf, io::Error),
    Write(PathBuf, io::Error),
    /// A document is not written over what is at its path unless asked to.
    Exists(PathBuf),
    Parse(PathBuf, DocumentError),
    UnknownTenant(String),
    UnknownRealm(String),
    /// A document without a realm name.
    Unnamed(PathBuf),
    /// A dry run of a tenant document naming a tenant that does not exist yet.
    DryRunOfNewTenant(String),
    Storage(StorageError),
    Refused(AdminError),
}

impl fmt::Display for TransferError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Read(path, error) => write!(f, "cannot read {}: {error}", path.display()),
            Self::Write(path, error) => write!(f, "cannot write {}: {error}", path.display()),
            Self::Exists(path) => write!(f, "{} exists; --force replaces it", path.display()),
            Self::Parse(path, error) => {
                write!(f, "{} is no realm document: {error}", path.display())
            }
            Self::UnknownTenant(name) => write!(f, "no tenant {name}"),
            Self::UnknownRealm(name) => write!(f, "no realm {name}"),
            Self::Unnamed(path) => write!(f, "{} names no realm", path.display()),
            Self::DryRunOfNewTenant(name) => {
                write!(f, "no tenant {name}: dry runs need an existing tenant")
            }
            Self::Storage(error) => error.fmt(f),
            Self::Refused(error) => error.fmt(f).and_then(|()| {
                error
                    .field_errors()
                    .iter()
                    .try_for_each(|refused| write!(f, "\n  {}: {}", refused.at(), refused.text()))
            }),
        }
    }
}

impl Error for TransferError {}

impl From<StorageError> for TransferError {
    fn from(error: StorageError) -> Self {
        Self::Storage(error)
    }
}

impl From<AdminError> for TransferError {
    fn from(error: AdminError) -> Self {
        Self::Refused(error)
    }
}
