//! The operator's theme directory from the command line: what can be replaced, and a built-in
//! file copied in to start from.

use std::error::Error;
use std::fmt;
use std::io;
use std::path::{Path, PathBuf};

use clap::{Args, Subcommand};
use futures::{StreamExt, TryStreamExt, stream};
use kc_theme::built_in_files;
use tokio::fs;
use tokio::io::AsyncWriteExt;

use super::BoxError;
use crate::ServerConfig;

#[derive(Debug, Args)]
pub(super) struct ThemeArgs {
    #[command(subcommand)]
    command: ThemeCommand,
}

#[derive(Debug, Subcommand)]
enum ThemeCommand {
    /// List the built-in theme's files, by the path that replaces each in a theme directory.
    List,
    /// Copy built-in files into the theme directory, to change them there.
    Eject(EjectArgs),
}

#[derive(Debug, Args)]
struct EjectArgs {
    /// Paths as `theme list` prints them, e.g. `templates/login.html` or `static/login.css`.
    #[arg(required = true)]
    files: Vec<String>,
    /// The theme directory; without it the configured `theme.directory`.
    #[arg(long)]
    directory: Option<PathBuf>,
    /// Replace files the directory holds already.
    #[arg(long)]
    force: bool,
}

pub(super) async fn theme(config: &ServerConfig, args: ThemeArgs) -> Result<(), BoxError> {
    match args.command {
        ThemeCommand::List => {
            let listing: String = built_in_files()
                .into_iter()
                .map(|(path, _)| path + "\n")
                .collect();
            tokio::io::stdout().write_all(listing.as_bytes()).await?;
            Ok(())
        }
        ThemeCommand::Eject(eject) => {
            let directory = eject
                .directory
                .clone()
                .or_else(|| config.theme.directory.clone())
                .ok_or(NoDirectory)?;
            let chosen = chosen(&eject.files)?;
            stream::iter(chosen)
                .map(Ok)
                .try_for_each(|(path, content)| write(&directory, path, content, eject.force))
                .await
        }
    }
}

/// The built-in files `requested` names; an unknown path is an error.
fn chosen(requested: &[String]) -> Result<Vec<(String, Vec<u8>)>, BoxError> {
    let files = built_in_files();
    requested
        .iter()
        .map(|path| {
            files
                .iter()
                .find(|(known, _)| known == path)
                .cloned()
                .ok_or_else(|| BoxError::from(format!("no built-in theme file is {path}")))
        })
        .collect()
}

async fn write(
    directory: &Path,
    path: String,
    content: Vec<u8>,
    force: bool,
) -> Result<(), BoxError> {
    let target = directory.join(&path);
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent).await?;
    }
    let mut options = fs::OpenOptions::new();
    let options = if force {
        options.write(true).create(true).truncate(true)
    } else {
        options.write(true).create_new(true)
    };
    let mut file = options
        .open(&target)
        .await
        .map_err(|err| match err.kind() {
            io::ErrorKind::AlreadyExists => {
                BoxError::from(format!("{} exists; --force replaces it", target.display()))
            }
            _ => err.into(),
        })?;
    file.write_all(&content).await?;
    file.flush().await?;
    tracing::info!(file = %target.display(), "ejected");
    Ok(())
}

/// `theme eject` without a directory to eject into.
#[derive(Debug)]
struct NoDirectory;

impl fmt::Display for NoDirectory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("no theme directory: pass --directory or configure theme.directory")
    }
}

impl Error for NoDirectory {}

#[cfg(test)]
mod tests {
    use uuid::Uuid;

    use super::*;

    const LOGIN: &str = "templates/login.html";

    #[test]
    fn only_built_in_paths_are_ejected() {
        let login = chosen(&[LOGIN.to_owned()]).unwrap();
        assert_eq!(login.len(), 1);
        assert!(chosen(&["templates/missing.html".to_owned()]).is_err());
    }

    #[tokio::test]
    async fn ejecting_never_replaces_a_file_unless_forced() {
        let directory = std::env::temp_dir().join(Uuid::now_v7().to_string());
        let [(path, content)] = chosen(&[LOGIN.to_owned()]).unwrap().try_into().unwrap();
        write(&directory, path.clone(), content.clone(), false)
            .await
            .unwrap();
        assert_eq!(
            tokio::fs::read(directory.join(&path)).await.unwrap(),
            content
        );

        tokio::fs::write(directory.join(&path), b"changed")
            .await
            .unwrap();
        assert!(
            write(&directory, path.clone(), content.clone(), false)
                .await
                .is_err()
        );
        assert_eq!(
            tokio::fs::read(directory.join(&path)).await.unwrap(),
            b"changed"
        );
        write(&directory, path.clone(), content.clone(), true)
            .await
            .unwrap();
        assert_eq!(
            tokio::fs::read(directory.join(&path)).await.unwrap(),
            content
        );
        tokio::fs::remove_dir_all(directory).await.unwrap();
    }
}
