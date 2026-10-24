use schemars::generate::SchemaSettings;
use serde_json::Value;

use super::document::RealmDocument;

/// The JSON Schema (2020-12) realm documents follow, generated from their types, for editors
/// and validators.
#[must_use]
pub fn document_schema() -> Value {
    SchemaSettings::draft2020_12()
        .into_generator()
        .into_root_schema_for::<RealmDocument>()
        .to_value()
}
