//! An operator's theme directory: files replacing the built-in theme's of the same path.

use std::collections::BTreeMap;

use crate::TEMPLATES;
use crate::assets::Assets;
use crate::vocabulary::directory;

/// The operator's replacements of built-in templates (`templates/{name}`) and assets
/// (`static/{name}`), by the built-in name they replace.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ThemeFiles {
    templates: BTreeMap<&'static str, String>,
    assets: BTreeMap<&'static str, Vec<u8>>,
}

/// Why a file of a theme directory replaces nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Ignored {
    /// No built-in file has its path.
    Unknown(String),
    /// A template that is not UTF-8.
    NotText(String),
}

impl ThemeFiles {
    /// The files of `entries`, paths below the directory with `/` between segments, that
    /// replace a built-in one, and the others.
    pub fn from_entries(
        entries: impl IntoIterator<Item = (String, Vec<u8>)>,
    ) -> (Self, Vec<Ignored>) {
        entries.into_iter().fold(
            (Self::default(), Vec::new()),
            |(files, ignored), (path, content)| match files.with(&path, content) {
                Ok(files) => (files, ignored),
                Err((files, why)) => (files, [ignored, vec![why]].concat()),
            },
        )
    }

    fn with(self, path: &str, content: Vec<u8>) -> Result<Self, (Self, Ignored)> {
        let template = path
            .strip_prefix(directory::TEMPLATES)
            .and_then(|rest| rest.strip_prefix(directory::SEPARATOR))
            .and_then(|name| TEMPLATES.iter().find(|(known, _)| *known == name))
            .map(|(name, _)| *name);
        let asset = path
            .strip_prefix(directory::STATIC)
            .and_then(|rest| rest.strip_prefix(directory::SEPARATOR))
            .and_then(|name| Assets::built_in().name_of(name));
        match (template, asset) {
            (Some(name), _) => match String::from_utf8(content) {
                Ok(source) => Ok(Self {
                    templates: self.templates.into_iter().chain([(name, source)]).collect(),
                    ..self
                }),
                Err(_) => Err((self, Ignored::NotText(path.to_owned()))),
            },
            (None, Some(name)) => Ok(Self {
                assets: self.assets.into_iter().chain([(name, content)]).collect(),
                ..self
            }),
            (None, None) => Err((self, Ignored::Unknown(path.to_owned()))),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.templates.is_empty() && self.assets.is_empty()
    }

    pub(crate) fn templates(&self) -> impl Iterator<Item = (&'static str, &str)> {
        self.templates
            .iter()
            .map(|(name, source)| (*name, source.as_str()))
    }

    pub(crate) fn asset(&self, name: &str) -> Option<&[u8]> {
        self.assets.get(name).map(Vec::as_slice)
    }
}

/// The built-in theme's files, by their path in a theme directory, sorted: what an operator
/// starts from.
pub fn built_in_files() -> Vec<(String, Vec<u8>)> {
    let templates = TEMPLATES.iter().map(|(name, source)| {
        (
            [directory::TEMPLATES, directory::SEPARATOR, name].concat(),
            source.as_bytes().to_vec(),
        )
    });
    let assets = Assets::built_in().into_files().map(|(name, content)| {
        (
            [directory::STATIC, directory::SEPARATOR, name].concat(),
            content,
        )
    });
    let sorted: BTreeMap<String, Vec<u8>> = templates.chain(assets).collect();
    sorted.into_iter().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const LOGIN: &str = "templates/login.html";
    const STYLESHEET: &str = "static/login.css";
    const SOURCE: &str = "{% extends \"base.html\" %}";
    const CSS: &[u8] = b":root { --kc-seed: #0f766e; }";

    fn entry(path: &str, content: &[u8]) -> (String, Vec<u8>) {
        (path.to_owned(), content.to_vec())
    }

    #[test]
    fn files_replace_the_built_in_ones_of_their_path() {
        let (files, ignored) =
            ThemeFiles::from_entries([entry(LOGIN, SOURCE.as_bytes()), entry(STYLESHEET, CSS)]);
        assert!(ignored.is_empty(), "{ignored:?}");
        assert_eq!(
            files.templates().collect::<Vec<_>>(),
            [("login.html", SOURCE)]
        );
        assert_eq!(files.asset("login.css"), Some(CSS));
        assert!(!files.is_empty());
    }

    #[test]
    fn other_files_replace_nothing() {
        let (files, ignored) = ThemeFiles::from_entries([
            entry("templates/missing.html", SOURCE.as_bytes()),
            entry("static/app.js", CSS),
            entry("login.html", SOURCE.as_bytes()),
            entry("templatesXlogin.html", SOURCE.as_bytes()),
            entry(LOGIN, b"\xFF\xFE"),
        ]);
        assert!(files.is_empty());
        assert_eq!(
            ignored,
            [
                Ignored::Unknown("templates/missing.html".to_owned()),
                Ignored::Unknown("static/app.js".to_owned()),
                Ignored::Unknown("login.html".to_owned()),
                Ignored::Unknown("templatesXlogin.html".to_owned()),
                Ignored::NotText(LOGIN.to_owned()),
            ]
        );
    }

    #[test]
    fn every_built_in_file_is_listed_by_the_path_that_replaces_it() {
        let listed = built_in_files();
        let (files, ignored) = ThemeFiles::from_entries(listed.clone());
        assert!(ignored.is_empty(), "{ignored:?}");
        assert_eq!(files.templates().count(), TEMPLATES.len());
        assert!(listed.iter().any(|(path, _)| path == LOGIN));
        assert!(listed.iter().any(|(path, _)| path == STYLESHEET));
    }
}
