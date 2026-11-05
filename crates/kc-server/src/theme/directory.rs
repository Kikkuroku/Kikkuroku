//! Reading an operator's theme directory.

use std::io;
use std::path::Path;

use futures::TryStreamExt;
use kc_theme::vocabulary::directory;
use tokio::fs;
use tokio_stream::wrappers::ReadDirStream;

/// The regular files directly in the directory's `templates` and `static`, by their path below
/// it with `/` between segments; a missing subdirectory holds none.
pub(crate) async fn entries(root: &Path) -> io::Result<Vec<(String, Vec<u8>)>> {
    let (templates, assets) = futures::try_join!(
        files(root, directory::TEMPLATES),
        files(root, directory::STATIC)
    )?;
    Ok([templates, assets].concat())
}

async fn files(root: &Path, folder: &'static str) -> io::Result<Vec<(String, Vec<u8>)>> {
    let listing = match fs::read_dir(root.join(folder)).await {
        Ok(listing) => listing,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => return Err(err),
    };
    ReadDirStream::new(listing)
        .try_filter_map(|entry| async move {
            let path = entry.path();
            if !fs::metadata(&path).await?.is_file() {
                return Ok(None);
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            let content = fs::read(&path).await?;
            Ok(Some((
                [folder, directory::SEPARATOR, &name].concat(),
                content,
            )))
        })
        .try_collect()
        .await
}

#[cfg(test)]
mod tests {
    use uuid::Uuid;

    use super::*;

    #[tokio::test]
    async fn files_of_both_folders_are_read_and_anything_else_is_left() {
        let root = std::env::temp_dir().join(Uuid::now_v7().to_string());
        let templates = root.join(directory::TEMPLATES);
        tokio::fs::create_dir_all(templates.join("nested"))
            .await
            .unwrap();
        tokio::fs::write(templates.join("login.html"), b"login")
            .await
            .unwrap();
        tokio::fs::write(templates.join("nested").join("deep.html"), b"deep")
            .await
            .unwrap();
        tokio::fs::write(root.join("README"), b"readme")
            .await
            .unwrap();

        let found = entries(&root).await.unwrap();

        assert_eq!(
            found,
            [("templates/login.html".to_owned(), b"login".to_vec())]
        );
        let missing = root.join("missing");
        assert_eq!(entries(&missing).await.unwrap(), []);
        tokio::fs::remove_dir_all(root).await.unwrap();
    }
}
