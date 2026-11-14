use std::iter;

use kc_media::MediaType;
use serde::{Deserialize, Serialize};

const PNG_SIGNATURE: &[u8] = b"\x89PNG\r\n\x1a\n";
const JPEG_SIGNATURE: &[u8] = b"\xFF\xD8\xFF";
const RIFF: &[u8] = b"RIFF";
const WEBP: &[u8] = b"WEBP";
const RIFF_SIZE_BYTES: usize = 4;
/// Where a WebP file names its format, after `RIFF` and the file's size.
const WEBP_AT: usize = RIFF.len() + RIFF_SIZE_BYTES;
const BYTE_ORDER_MARK: char = '\u{feff}';
const SVG_ROOT: &str = "<svg";
const PROCESSING_INSTRUCTION: (&str, &str) = ("<?", "?>");
const COMMENT: (&str, &str) = ("<!--", "-->");
const DECLARATION: (&str, &str) = ("<!", ">");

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
                .get(WEBP_AT..)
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

#[cfg(test)]
mod tests {
    use super::*;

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
