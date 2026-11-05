//! The files the pages load, addressed by a digest of their content.

use std::collections::BTreeMap;

use kc_crypto::sha256_hex;
use kc_media::MediaType;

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
    content: &'static [u8],
    digest: String,
}

impl Asset {
    fn new(name: &'static str, media_type: MediaType, content: &'static [u8]) -> Self {
        Self {
            name,
            media_type,
            content,
            digest: digest_of(content),
        }
    }

    pub fn name(&self) -> &'static str {
        self.name
    }

    pub fn media_type(&self) -> MediaType {
        self.media_type
    }

    pub fn content(&self) -> &'static [u8] {
        self.content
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
                    include_bytes!("../static/login.css"),
                ),
                Asset::new(
                    asset::WEBAUTHN,
                    MediaType::JavaScript,
                    include_bytes!("../static/webauthn.js"),
                ),
            ]
            .into_iter()
            .map(|asset| (asset.name, asset))
            .collect(),
        )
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
