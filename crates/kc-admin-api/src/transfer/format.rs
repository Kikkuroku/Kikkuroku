use std::error::Error;
use std::fmt;
use std::path::Path;

use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::error::Category;

use kc_media::MediaType;

use crate::vocabulary::extension;

/// Root of the field paths `serde_path_to_error` reports.
const ROOT_PATH: &str = ".";

/// The formats documents are read and written in.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum DocumentFormat {
    #[default]
    Json,
    Yaml,
}

/// Why a document could not be read or written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DocumentError {
    at: Option<String>,
    message: String,
}

impl DocumentError {
    /// Where in the document, e.g. `clients[0].clientId`; `None` for the document as a whole.
    pub fn at(&self) -> Option<&str> {
        self.at.as_deref()
    }

    pub fn message(&self) -> &str {
        &self.message
    }

    fn whole(message: &impl fmt::Display) -> Self {
        Self {
            at: None,
            message: message.to_string(),
        }
    }

    fn located(path: String, message: &impl fmt::Display) -> Self {
        Self {
            at: (path != ROOT_PATH).then_some(path),
            message: message.to_string(),
        }
    }
}

impl fmt::Display for DocumentError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.at {
            Some(at) => write!(f, "{at}: {}", self.message),
            None => f.write_str(&self.message),
        }
    }
}

impl Error for DocumentError {}

impl DocumentFormat {
    /// The format of a file by its extension: `.yaml` and `.yml` are YAML, anything else JSON.
    pub fn of_path(path: &Path) -> Self {
        let yaml = path
            .extension()
            .and_then(|extension| extension.to_str())
            .is_some_and(|found| {
                extension::YAML
                    .iter()
                    .any(|yaml| found.eq_ignore_ascii_case(yaml))
            });
        if yaml { Self::Yaml } else { Self::Json }
    }

    /// Whether `path` names a document file: `.json`, `.yaml` or `.yml`.
    pub fn is_document(path: &Path) -> bool {
        path.extension()
            .and_then(|extension| extension.to_str())
            .is_some_and(|found| {
                [extension::JSON]
                    .iter()
                    .chain(&extension::YAML)
                    .any(|known| found.eq_ignore_ascii_case(known))
            })
    }

    pub const fn of(media: MediaType) -> Option<Self> {
        match media {
            MediaType::Json => Some(Self::Json),
            MediaType::Yaml => Some(Self::Yaml),
            _ => None,
        }
    }

    /// The format a `Content-Type` value names, if any.
    pub fn of_media_type(value: &str) -> Option<Self> {
        MediaType::of(value).and_then(Self::of)
    }

    pub const fn media_type(self) -> &'static str {
        match self {
            Self::Json => MediaType::Json.as_str(),
            Self::Yaml => MediaType::Yaml.as_str(),
        }
    }

    /// The document in `bytes`; errors name the failing field when there is one.
    pub fn parse<D: DeserializeOwned>(self, bytes: &[u8]) -> Result<D, DocumentError> {
        match self {
            Self::Json => parse_json(bytes),
            Self::Yaml => parse_yaml(bytes),
        }
    }

    /// `document` as indented text in this format.
    pub fn render(self, document: &impl Serialize) -> Result<Vec<u8>, DocumentError> {
        match self {
            Self::Json => {
                serde_json::to_vec_pretty(document).map_err(|error| DocumentError::whole(&error))
            }
            Self::Yaml => serde_saphyr::to_string(document)
                .map(String::into_bytes)
                .map_err(|error| DocumentError::whole(&error)),
        }
    }
}

fn parse_json<D: DeserializeOwned>(bytes: &[u8]) -> Result<D, DocumentError> {
    let deserializer = &mut serde_json::Deserializer::from_slice(bytes);
    let value = serde_path_to_error::deserialize(&mut *deserializer).map_err(|error| {
        let path = error.path().to_string();
        let inner = error.into_inner();
        match inner.classify() {
            Category::Data => DocumentError::located(path, &inner),
            Category::Io | Category::Syntax | Category::Eof => DocumentError::whole(&inner),
        }
    })?;
    deserializer
        .end()
        .map_err(|error| DocumentError::whole(&error))?;
    Ok(value)
}

/// YAML through `serde_path_to_error`, whose path the parser's error type cannot carry, so it is
/// kept aside while the parser finishes.
fn parse_yaml<D: DeserializeOwned>(bytes: &[u8]) -> Result<D, DocumentError> {
    let options = serde_saphyr::options! { with_snippet: false };
    let mut failed_at = None;
    serde_saphyr::with_deserializer_from_slice_with_options(bytes, options, |deserializer| {
        serde_path_to_error::deserialize(deserializer).map_err(|error| {
            failed_at = Some(error.path().to_string());
            error.into_inner()
        })
    })
    .map_err(|error| match failed_at {
        Some(path) => DocumentError::located(path, &error),
        None => DocumentError::whole(&error),
    })
}

#[cfg(test)]
mod tests {
    use serde::Deserialize;

    use super::*;

    #[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Outer {
        name: String,
        inner: Vec<Inner>,
    }

    #[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Inner {
        value: u8,
    }

    #[test]
    fn both_formats_round_trip_and_name_failing_fields() {
        let outer = Outer {
            name: "shop".to_owned(),
            inner: vec![Inner { value: 1 }, Inner { value: 2 }],
        };
        for format in [DocumentFormat::Json, DocumentFormat::Yaml] {
            let text = format.render(&outer).unwrap();
            assert_eq!(format.parse::<Outer>(&text).unwrap(), outer, "{format:?}");
        }
        let yaml = b"name: shop\ninner:\n  - value: 1\n  - value: 300\n";
        let error = DocumentFormat::Yaml.parse::<Outer>(yaml).unwrap_err();
        assert_eq!(error.at(), Some("inner[1].value"));
        let unknown = b"name: shop\ninner: []\nextra: 1\n";
        assert_eq!(
            DocumentFormat::Yaml
                .parse::<Outer>(unknown)
                .unwrap_err()
                .at(),
            Some("extra")
        );
        let repeated = b"name: shop\nname: outlet\ninner: []\n";
        assert!(DocumentFormat::Yaml.parse::<Outer>(repeated).is_err());
        let json = br#"{"name": "shop", "inner": [{"value": "x"}]}"#;
        assert_eq!(
            DocumentFormat::Json.parse::<Outer>(json).unwrap_err().at(),
            Some("inner[0].value")
        );
        assert_eq!(
            DocumentFormat::Json.parse::<Outer>(b"{").unwrap_err().at(),
            None
        );
    }

    /// Nine levels of ten aliases each: a billion leaves once expanded.
    #[test]
    fn alias_bombs_are_refused_before_they_expand() {
        const LEVELS: [&str; 9] = ["a", "b", "c", "d", "e", "f", "g", "h", "i"];
        const FAN_OUT: usize = 10;
        let first = format!("a: &a [{}]\n", ["\"lol\""; FAN_OUT].join(", "));
        let bomb = LEVELS.windows(2).fold(first, |yaml, pair| {
            let (previous, name) = (pair[0], pair[1]);
            let aliases = vec![format!("*{previous}"); FAN_OUT].join(", ");
            format!("{yaml}{name}: &{name} [{aliases}]\n")
        });
        let parsed = DocumentFormat::Yaml.parse::<serde_json::Value>(bomb.as_bytes());
        let refusal = parsed.unwrap_err().to_string();
        assert!(refusal.contains("budget"), "{refusal}");
    }

    #[test]
    fn formats_follow_extensions_and_media_types() {
        assert_eq!(
            DocumentFormat::of_path(Path::new("shop.YML")),
            DocumentFormat::Yaml
        );
        assert_eq!(
            DocumentFormat::of_path(Path::new("shop.json")),
            DocumentFormat::Json
        );
        assert!(!DocumentFormat::is_document(Path::new("notes.txt")));
        assert_eq!(
            DocumentFormat::of_media_type("text/yaml"),
            Some(DocumentFormat::Yaml)
        );
        assert_eq!(DocumentFormat::of_media_type("text/plain"), None);
    }
}
