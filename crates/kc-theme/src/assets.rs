//! The files the pages load, addressed by a digest of their content.

use std::borrow::Cow;
use std::collections::BTreeMap;

use kc_crypto::sha256_hex;
use kc_media::MediaType;

use crate::files::ThemeFiles;
use crate::vocabulary::asset;

/// The hex digits of a content's SHA-256 digest an asset's path carries.
const DIGEST_CHARS: usize = 16;
pub(crate) const PATH_SEPARATOR: &str = "/";

/// A file the pages load. Its path carries a digest of its content, so browsers may keep it
/// for good: changed content comes at another path.
#[derive(Debug, Clone)]
pub struct Asset {
    name: &'static str,
    media_type: MediaType,
    content: Cow<'static, [u8]>,
    digest: String,
}

impl Asset {
    fn new(name: &'static str, media_type: MediaType, content: Cow<'static, [u8]>) -> Self {
        Self {
            name,
            media_type,
            digest: digest_of(&content),
            content,
        }
    }

    pub fn name(&self) -> &'static str {
        self.name
    }

    pub fn media_type(&self) -> MediaType {
        self.media_type
    }

    pub fn content(&self) -> &[u8] {
        &self.content
    }

    pub fn digest(&self) -> &str {
        &self.digest
    }

    /// Where it is below a realm's resources: `{digest}/{name}`.
    pub fn path(&self) -> String {
        [self.digest.as_str(), PATH_SEPARATOR, self.name].concat()
    }
}

/// The first hex digits of the SHA-256 of `content`, which addresses it.
pub(crate) fn digest_of(content: &[u8]) -> String {
    sha256_hex(content).chars().take(DIGEST_CHARS).collect()
}

/// The assets of the built-in theme, by name.
#[derive(Debug, Clone)]
pub struct Assets(BTreeMap<&'static str, Asset>);

impl Assets {
    pub fn built_in() -> Self {
        Self(
            [
                Asset::new(
                    asset::STYLESHEET,
                    MediaType::Css,
                    Cow::Borrowed(include_bytes!("../static/login.css")),
                ),
                Asset::new(
                    asset::WEBAUTHN,
                    MediaType::JavaScript,
                    Cow::Borrowed(include_bytes!("../static/webauthn.js")),
                ),
            ]
            .into_iter()
            .map(|asset| (asset.name, asset))
            .collect(),
        )
    }

    /// The built-in assets, with those `files` replace in their place.
    pub(crate) fn replaced_by(self, files: &ThemeFiles) -> Self {
        Self(
            self.0
                .into_iter()
                .map(|(name, asset)| match files.asset(name) {
                    Some(content) => (
                        name,
                        Asset::new(name, asset.media_type, Cow::Owned(content.to_vec())),
                    ),
                    None => (name, asset),
                })
                .collect(),
        )
    }

    /// The name `name` stands for, when it is an asset's.
    pub(crate) fn name_of(&self, name: &str) -> Option<&'static str> {
        self.0.get_key_value(name).map(|(known, _)| *known)
    }

    /// Every asset's name and content.
    pub(crate) fn into_files(self) -> impl Iterator<Item = (&'static str, Vec<u8>)> {
        self.0
            .into_iter()
            .map(|(name, asset)| (name, asset.content.into_owned()))
    }

    pub fn get(&self, name: &str) -> Option<&Asset> {
        self.0.get(name)
    }

    /// The address of `name` below `resources`, or an empty one for an unknown asset.
    pub(crate) fn url(&self, resources: &str, name: &str) -> String {
        self.get(name)
            .map(|asset| below(resources, &asset.path()))
            .unwrap_or_default()
    }
}

/// `path` below a realm's `resources`.
pub(crate) fn below(resources: &str, path: &str) -> String {
    [resources, PATH_SEPARATOR, path].concat()
}

#[cfg(test)]
mod tests {
    use super::*;

    const CSS: &[u8] = b":root { --kc-seed: #0f766e; }";

    #[test]
    fn digests_are_the_first_hex_digits_of_the_sha_256() {
        let digest = digest_of(CSS);
        assert_eq!(digest.len(), DIGEST_CHARS);
        assert!(sha256_hex(CSS).starts_with(&digest));
    }

    #[test]
    fn replaced_assets_keep_their_type_and_get_another_digest() {
        let (files, _) = ThemeFiles::from_entries([("static/login.css".to_owned(), CSS.to_vec())]);
        let built_in = Assets::built_in();
        let replaced = Assets::built_in().replaced_by(&files);
        let stylesheet = replaced.get(asset::STYLESHEET).unwrap();
        assert_eq!(stylesheet.content(), CSS);
        assert_eq!(stylesheet.media_type(), MediaType::Css);
        assert_ne!(
            stylesheet.digest(),
            built_in.get(asset::STYLESHEET).unwrap().digest()
        );
        assert_eq!(
            replaced.get(asset::WEBAUTHN).unwrap().digest(),
            built_in.get(asset::WEBAUTHN).unwrap().digest()
        );
    }

    #[test]
    fn names_are_known_only_for_assets() {
        let assets = Assets::built_in();
        assert_eq!(assets.name_of(asset::STYLESHEET), Some(asset::STYLESHEET));
        assert_eq!(assets.name_of("app.js"), None);
        assert_eq!(assets.into_files().count(), 2);
    }
}
