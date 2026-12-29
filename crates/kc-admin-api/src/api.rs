//! The admin API's routes, registered with what its OpenAPI document says about them.

use serde_json::{Map, Value};

pub(crate) use kc_openapi::{Doc, delete, get, post, put};

use kc_media::MediaType;

use crate::auth::{AdminAction, AdminRole};
use crate::request::{Addressing, Target};
use crate::state::AdminState;
use crate::vocabulary::openapi;

/// Admin routes and their operations.
pub(crate) type Api = kc_openapi::Api<AdminState, Requirement>;

/// Realm and tenant documents come and go in JSON or YAML.
pub(crate) const DOCUMENTS: kc_openapi::Media =
    kc_openapi::Media(&[MediaType::Json.as_str(), MediaType::Yaml.as_str()]);

/// SAML metadata comes as such or as generic XML.
pub(crate) const SAML_METADATA: kc_openapi::Media = kc_openapi::Media(&[
    MediaType::SamlMetadata.essence(),
    MediaType::Xml.essence(),
    MediaType::TextXml.essence(),
]);

/// WebAssembly components come as their binary modules.
pub(crate) const WASM_MODULE: kc_openapi::Media = kc_openapi::Media(&[MediaType::Wasm.as_str()]);

/// The images of a realm's theme come in the formats its pages show.
pub(crate) const THEME_IMAGE: kc_openapi::Media = kc_openapi::Media(&[
    MediaType::Png.as_str(),
    MediaType::Jpeg.as_str(),
    MediaType::Webp.as_str(),
    MediaType::Svg.as_str(),
]);

/// A body of raw bytes, in the media type an operation names.
pub(crate) struct Binary;

impl schemars::JsonSchema for Binary {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        stringify!(Binary).into()
    }

    fn json_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({"type": "string", "format": "binary"})
    }
}

/// What an operation requires of its caller.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Requirement {
    pub(crate) actions: &'static [AdminAction],
    pub(crate) addressing: Addressing,
    /// What the actions are authorized on.
    pub(crate) targets: &'static [Target],
    /// Actions on what the request names outside its path.
    pub(crate) also: &'static [(AdminAction, Target)],
}

impl kc_openapi::Requirement for Requirement {
    /// The `realm-management` roles that together allow the operation (`realm-admin` always
    /// does), and whose tokens reach it.
    fn extensions(&self) -> Map<String, Value> {
        let roles = self
            .actions
            .iter()
            .chain(self.also.iter().map(|(action, _)| action))
            .map(|action| Value::from(AdminRole::least_granting(*action).name()))
            .collect();
        Map::from_iter([
            (openapi::REQUIRED_ROLES.to_owned(), Value::Array(roles)),
            (
                openapi::ADDRESSING.to_owned(),
                serde_json::to_value(self.addressing).unwrap_or_default(),
            ),
        ])
    }
}
