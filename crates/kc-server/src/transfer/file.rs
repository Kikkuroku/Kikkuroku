//! Documents read from and written to files.

use std::io;
use std::path::Path;

use kc_admin_api::transfer::DocumentFormat;
use serde::Serialize;
use serde::de::DeserializeOwned;
use tokio::fs;
use tokio::io::AsyncWriteExt;

use super::TransferError;

/// Only the owner reads and writes a written document, which may carry secrets.
#[cfg(unix)]
const DOCUMENT_MODE: u32 = 0o600;

/// What becomes of a file already at the path a document is written to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Overwrite {
    /// The document is not written.
    Refused,
    /// The file is removed first; a link is removed itself, not what it points to.
    Allowed,
}

/// The document at `path`, a realm or a tenant document, in YAML for `.yaml` and `.yml` files
/// and JSON otherwise.
pub async fn read_document<D: DeserializeOwned>(path: &Path) -> Result<D, TransferError> {
    let bytes = fs::read(path)
        .await
        .map_err(|error| TransferError::Read(path.to_owned(), error))?;
    DocumentFormat::of_path(path)
        .parse(&bytes)
        .map_err(|error| TransferError::Parse(path.to_owned(), error))
}

/// Writes `document` in `format` to a new file at `path` that only its owner can read. The
/// file is always created, never opened: nothing at `path`, a link included, is written through.
pub async fn write_document(
    path: &Path,
    document: &impl Serialize,
    format: DocumentFormat,
    overwrite: Overwrite,
) -> Result<(), TransferError> {
    let failed = |error| TransferError::Write(path.to_owned(), error);
    let bytes = format
        .render(document)
        .map_err(|error| failed(io::Error::other(error)))?;
    if overwrite == Overwrite::Allowed {
        removed(path).await.map_err(failed)?;
    }
    let mut file = owner_only(fs::OpenOptions::new().write(true).create_new(true))
        .open(path)
        .await
        .map_err(|error| match error.kind() {
            io::ErrorKind::AlreadyExists => TransferError::Exists(path.to_owned()),
            _ => failed(error),
        })?;
    file.write_all(&bytes).await.map_err(failed)?;
    file.flush().await.map_err(failed)
}

/// Removes what is at `path`, if anything.
async fn removed(path: &Path) -> io::Result<()> {
    match fs::remove_file(path).await {
        Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
        _ => Ok(()),
    }
}

#[cfg(unix)]
fn owner_only(options: &mut fs::OpenOptions) -> &mut fs::OpenOptions {
    options.mode(DOCUMENT_MODE)
}

#[cfg(not(unix))]
fn owner_only(options: &mut fs::OpenOptions) -> &mut fs::OpenOptions {
    options
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use serde_json::{Value, json};
    use uuid::Uuid;

    use super::*;

    const FILE: &str = "realm.json";
    const KEPT: &str = "kept";

    async fn directory() -> PathBuf {
        let directory = std::env::temp_dir().join(Uuid::now_v7().to_string());
        fs::create_dir_all(&directory).await.unwrap();
        directory
    }

    fn document() -> Value {
        json!({ "version": 1, "realm": "shop" })
    }

    async fn written(path: &Path, overwrite: Overwrite) -> Result<(), TransferError> {
        write_document(path, &document(), DocumentFormat::Json, overwrite).await
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn exported_documents_are_readable_by_their_owner_only() {
        use std::os::unix::fs::PermissionsExt;

        let path = directory().await.join(FILE);
        written(&path, Overwrite::Refused).await.unwrap();
        let mode = fs::metadata(&path).await.unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        assert_eq!(read_document::<Value>(&path).await.unwrap(), document());
    }

    #[tokio::test]
    async fn exports_do_not_replace_existing_files_unless_forced() {
        let path = directory().await.join(FILE);
        fs::write(&path, KEPT).await.unwrap();
        assert!(matches!(
            written(&path, Overwrite::Refused).await,
            Err(TransferError::Exists(refused)) if refused == path
        ));
        assert_eq!(fs::read_to_string(&path).await.unwrap(), KEPT);

        written(&path, Overwrite::Allowed).await.unwrap();
        assert_eq!(read_document::<Value>(&path).await.unwrap(), document());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_forced_export_tightens_the_permissions_of_the_file_it_replaces() {
        use std::os::unix::fs::PermissionsExt;

        let path = directory().await.join(FILE);
        fs::write(&path, KEPT).await.unwrap();
        fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644))
            .await
            .unwrap();
        written(&path, Overwrite::Allowed).await.unwrap();
        let mode = fs::metadata(&path).await.unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn exports_never_write_through_a_link() {
        let directory = directory().await;
        let (target, link) = (directory.join("target"), directory.join(FILE));
        fs::write(&target, KEPT).await.unwrap();
        fs::symlink(&target, &link).await.unwrap();

        assert!(matches!(
            written(&link, Overwrite::Refused).await,
            Err(TransferError::Exists(_))
        ));
        written(&link, Overwrite::Allowed).await.unwrap();
        assert_eq!(fs::read_to_string(&target).await.unwrap(), KEPT);
        assert!(!fs::symlink_metadata(&link).await.unwrap().is_symlink());
    }
}
