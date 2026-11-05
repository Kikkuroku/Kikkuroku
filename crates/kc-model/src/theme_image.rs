//! The images of a realm's theme settings: its logo and the picture of its pages' panel.

use std::fmt;
use std::iter;
use std::str::FromStr;

use kc_media::MediaType;
use serde::{Deserialize, Serialize};

use crate::context::{RealmContext, impl_realm_scoped};
use crate::error::ValidationError;
use crate::ids::{RealmId, TenantId};

const DIGEST: &str = "image digest";
const DIGEST_CHARS: usize = 64;
const NOT_A_DIGEST: &str = "is not 64 lowercase hexadecimal digits";

const PNG_SIGNATURE: &[u8] = b"\x89PNG\r\n\x1a\n";
const JPEG_SIGNATURE: &[u8] = b"\xFF\xD8\xFF";
const RIFF: &[u8] = b"RIFF";
const WEBP: &[u8] = b"WEBP";
const RIFF_SIZE_BYTES: usize = 4;
const BYTE_ORDER_MARK: char = '\u{feff}';
const SVG_ROOT: &str = "<svg";
const PROCESSING_INSTRUCTION: (&str, &str) = ("<?", "?>");
const COMMENT: (&str, &str) = ("<!--", "-->");
const DECLARATION: (&str, &str) = ("<!", ">");

/// The SHA-256 of an image's bytes as 64 lowercase hex digits: images are stored and addressed
/// by it.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct ImageDigest(String);

impl ImageDigest {
    pub fn parse(raw: &str) -> Result<Self, ValidationError> {
        (raw.len() == DIGEST_CHARS
            && raw
                .chars()
                .all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c)))
        .then(|| Self(raw.to_owned()))
        .ok_or_else(|| ValidationError::malformed(DIGEST, NOT_A_DIGEST))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ImageDigest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for ImageDigest {
    type Err = ValidationError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        Self::parse(raw)
    }
}

impl TryFrom<String> for ImageDigest {
    type Error = ValidationError;

    fn try_from(raw: String) -> Result<Self, Self::Error> {
        Self::parse(&raw)
    }
}

impl From<ImageDigest> for String {
    fn from(digest: ImageDigest) -> Self {
        digest.0
    }
}

/// The formats the pages show.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImageType {
    Png,
    Jpeg,
    Webp,
    /// Shown as an image only; served so that no script in it runs.
    Svg,
}

impl ImageType {
    pub const fn media_type(self) -> MediaType {
        match self {
            Self::Png => MediaType::Png,
            Self::Jpeg => MediaType::Jpeg,
            Self::Webp => MediaType::Webp,
            Self::Svg => MediaType::Svg,
        }
    }

    /// The format a request's media type names, if the pages show it.
    pub const fn of_media_type(media_type: MediaType) -> Option<Self> {
        match media_type {
            MediaType::Png => Some(Self::Png),
            MediaType::Jpeg => Some(Self::Jpeg),
            MediaType::Webp => Some(Self::Webp),
            MediaType::Svg => Some(Self::Svg),
            _ => None,
        }
    }

    /// The format of `content`, judged by its first bytes: a format's signature, or for SVG
    /// UTF-8 text whose first element, after a declaration and comments, is `svg`.
    pub fn of(content: &[u8]) -> Option<Self> {
        let webp = content.starts_with(RIFF)
            && content
                .get(RIFF.len() + RIFF_SIZE_BYTES..)
                .is_some_and(|rest| rest.starts_with(WEBP));
        if content.starts_with(PNG_SIGNATURE) {
            Some(Self::Png)
        } else if content.starts_with(JPEG_SIGNATURE) {
            Some(Self::Jpeg)
        } else if webp {
            Some(Self::Webp)
        } else {
            std::str::from_utf8(content)
                .ok()
                .filter(|text| svg_root_first(text))
                .map(|_| Self::Svg)
        }
    }
}

/// Whether the first element of `text` is `svg`.
fn svg_root_first(text: &str) -> bool {
    let start = text.trim_start_matches(BYTE_ORDER_MARK).trim_start();
    let prolog = [PROCESSING_INSTRUCTION, COMMENT, DECLARATION];
    let rest = iter::successors(Some(start), |rest| {
        prolog.iter().find_map(|(open, close)| {
            rest.strip_prefix(open)
                .and_then(|inside| inside.split_once(close))
                .map(|(_, after)| after.trim_start())
        })
    })
    .last()
    .unwrap_or(start);
    rest.strip_prefix(SVG_ROOT)
        .is_some_and(|after| after.starts_with(|c: char| c.is_whitespace() || c == '>'))
}

/// Where the theme shows an image.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum ImageSlot {
    /// In place of the realm's name.
    Logo,
    /// The panel's picture, in place of the palette's.
    Panel,
}

impl ImageSlot {
    pub const ALL: [Self; 2] = [Self::Logo, Self::Panel];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Logo => "logo",
            Self::Panel => "panel",
        }
    }
}

/// An image of a realm's theme settings, stored once per realm under its digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThemeImage {
    pub tenant_id: TenantId,
    pub realm_id: RealmId,
    pub digest: ImageDigest,
    pub image_type: ImageType,
    pub content: Vec<u8>,
}

impl ThemeImage {
    #[must_use]
    pub fn new(
        realm: RealmContext,
        digest: ImageDigest,
        image_type: ImageType,
        content: Vec<u8>,
    ) -> Self {
        Self {
            tenant_id: realm.tenant_id(),
            realm_id: realm.realm_id(),
            digest,
            image_type,
            content,
        }
    }
}

impl_realm_scoped!(ThemeImage => ThemeImage);

#[cfg(test)]
mod tests {
    use super::*;

    const DIGEST_HEX: &str = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";

    #[test]
    fn digests_are_64_lowercase_hex_digits() {
        assert_eq!(ImageDigest::parse(DIGEST_HEX).unwrap().as_str(), DIGEST_HEX);
        let shouted = DIGEST_HEX.to_ascii_uppercase();
        let short = DIGEST_HEX.get(1..).unwrap();
        let slashed = ["../", DIGEST_HEX.get(3..).unwrap()].concat();
        for refused in [shouted.as_str(), short, slashed.as_str(), ""] {
            assert!(ImageDigest::parse(refused).is_err(), "{refused}");
        }
    }

    #[test]
    fn raster_formats_are_known_by_their_signature() {
        assert_eq!(
            ImageType::of(b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR"),
            Some(ImageType::Png)
        );
        assert_eq!(
            ImageType::of(b"\xFF\xD8\xFF\xE0\0\x10JFIF"),
            Some(ImageType::Jpeg)
        );
        assert_eq!(
            ImageType::of(b"RIFF\x24\0\0\0WEBPVP8 "),
            Some(ImageType::Webp)
        );
        assert_eq!(ImageType::of(b"RIFF\x24\0\0\0WAVEfmt "), None);
        assert_eq!(ImageType::of(b"GIF89a"), None);
        assert_eq!(ImageType::of(b""), None);
    }

    #[test]
    fn formats_map_to_their_media_types_and_back() {
        for image_type in [
            ImageType::Png,
            ImageType::Jpeg,
            ImageType::Webp,
            ImageType::Svg,
        ] {
            assert_eq!(
                ImageType::of_media_type(image_type.media_type()),
                Some(image_type)
            );
        }
        assert_eq!(ImageType::of_media_type(MediaType::Html), None);
    }

    #[test]
    fn svg_is_text_whose_first_element_is_svg() {
        for svg in [
            "<svg xmlns=\"http://www.w3.org/2000/svg\"/>",
            "\u{feff}  <?xml version=\"1.0\"?>\n<!-- logo --><!DOCTYPE svg><svg>",
        ] {
            assert_eq!(ImageType::of(svg.as_bytes()), Some(ImageType::Svg), "{svg}");
        }
        for other in [
            "<html><body><svg></svg></body></html>",
            "<svgx>",
            "<!-- unclosed <svg>",
            "svg",
        ] {
            assert_eq!(ImageType::of(other.as_bytes()), None, "{other}");
        }
        assert_eq!(ImageType::of(b"<svg \xFF>"), None);
    }
}
