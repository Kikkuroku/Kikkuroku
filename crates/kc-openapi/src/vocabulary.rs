//! Members, values and syntax of OpenAPI documents.

/// Members and values of the document.
pub mod openapi {
    pub const VERSION: &str = "3.1.0";
    /// Where the generator puts the schemas the operations refer to.
    pub const DEFINITIONS: &str = "/components/schemas";
    pub const BEARER: &str = "bearer";
    pub const HTTP: &str = "http";
    pub const JWT: &str = "JWT";
    /// The responses every operation may answer with a problem on client errors.
    pub const CLIENT_ERRORS: &str = "4XX";
    /// The responses every operation may answer with a problem on server errors.
    pub const SERVER_ERRORS: &str = "5XX";
    pub const PROBLEM_DESCRIPTION: &str = "An RFC 9457 problem";
    pub const TYPE: &str = "type";
    pub const STRING: &str = "string";
    pub const FORMAT: &str = "format";
    pub const UUID: &str = "uuid";
    pub const REQUIRED: &str = "required";
    pub const PROPERTIES: &str = "properties";
    pub const ETAG_DESCRIPTION: &str = "The version of the representation, for If-Match";
    pub const IF_MATCH_DESCRIPTION: &str =
        "Apply the change only while the resource is at one of these versions (ETag), else 412";
    /// Replaced by the document's URL in the Swagger UI script.
    pub const DOCUMENT_URL_MARKER: &str = "__DOCUMENT_URL__";
    /// Replaced by the Swagger UI script's URL in its page.
    pub const INIT_URL_MARKER: &str = "__INIT_URL__";
    /// Where the Swagger UI page loads Swagger UI from.
    pub const SWAGGER_UI_DIST: &str = "https://cdn.jsdelivr.net/npm/swagger-ui-dist@5.17.14/";
}

/// JSON Schema and OpenAPI keywords the document is shaped with.
pub mod schema_keyword {
    pub const ONE_OF: &str = "oneOf";
    pub const ANY_OF: &str = "anyOf";
    pub const ALL_OF: &str = "allOf";
    pub const REF: &str = "$ref";
    pub const CONST: &str = "const";
    pub const ENUM: &str = "enum";
    pub const TYPE: &str = "type";
    pub const STRING: &str = "string";
    pub const NULL: &str = "null";
    pub const DESCRIPTION: &str = "description";
    pub const PROPERTIES: &str = "properties";
    pub const REQUIRED: &str = "required";
    pub const DISCRIMINATOR: &str = "discriminator";
    pub const PROPERTY_NAME: &str = "propertyName";
    pub const MAPPING: &str = "mapping";
    pub const COMPONENTS: &str = "components";
    pub const SCHEMAS: &str = "schemas";
    /// A parameter's location; parameters without `required: true` may be absent.
    pub const IN: &str = "in";
    pub const SCHEMA: &str = "schema";
    pub const REFERENCE_PREFIX: &str = "#/components/schemas/";
    /// Before each alternative's description in a closed enum's description.
    pub const VALUE_BULLET: &str = "\n- `";
    pub const VALUE_SEPARATOR: &str = "`: ";
    pub const PARAGRAPH: &str = "\n\n";
    /// Between the words of a tag value, e.g. `hardcoded_role`.
    pub const WORD_SEPARATOR: char = '_';
}

/// Route path syntax.
pub mod path {
    pub const SEPARATOR: &str = "/";
    pub const OPEN: &str = "{";
    /// Opens a capture of the rest of the path.
    pub const REST_OPEN: &str = "{*";
    pub const CLOSE: &str = "}";
}
