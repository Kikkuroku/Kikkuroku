//! Members of user profiles, native and Keycloak's (`UPConfig`).

pub(crate) const ATTRIBUTES: &str = "attributes";
pub(crate) const GROUPS: &str = "groups";
pub(crate) const NAME: &str = "name";
pub(crate) const DISPLAY_NAME: &str = "displayName";
pub(crate) const GROUP: &str = "group";
pub(crate) const MULTIVALUED: &str = "multivalued";
pub(crate) const REQUIRED: &str = "required";
pub(crate) const PERMISSIONS: &str = "permissions";
pub(crate) const DEFAULT_VALUE: &str = "defaultValue";
pub(crate) const VALIDATIONS: &str = "validations";
pub(crate) const ANNOTATIONS: &str = "annotations";
pub(crate) const SELECTOR: &str = "selector";
pub(crate) const SCOPES: &str = "scopes";
pub(crate) const TYPE: &str = "type";
pub(crate) const CUSTOM: &str = "custom";
pub(crate) const VALIDATOR: &str = "validator";
pub(crate) const CONFIG: &str = "config";
pub(crate) const MIN: &str = "min";
pub(crate) const MAX: &str = "max";
pub(crate) const ERROR_MESSAGE: &str = "errorMessage";
pub(crate) const KEYCLOAK_ERROR_MESSAGE: &str = "error-message";
pub(crate) const VALUES: &str = "values";
pub(crate) const OPTIONS: &str = "options";
pub(crate) const UNMANAGED_ATTRIBUTES: &str = "unmanagedAttributes";
pub(crate) const UNMANAGED_ATTRIBUTE_POLICY: &str = "unmanagedAttributePolicy";
pub(crate) const DISABLED: &str = "disabled";
pub(crate) const ACCESS: &str = "access";
pub(crate) const ACCESS_REQUIRED: &str = "required";
pub(crate) const ACCESS_READ_ONLY: &str = "read_only";
pub(crate) const READ_ONLY: &str = "readOnly";
/// The user query parameter that asks for the profile metadata.
pub(crate) const METADATA_PARAM: &str = "userProfileMetadata";

/// Keycloak's validator names and the native validation types they stand for.
pub(crate) const VALIDATORS: [(&str, &str); 11] = [
    ("length", "length"),
    ("pattern", "pattern"),
    ("email", "email"),
    ("uri", "uri"),
    ("integer", "integer"),
    ("double", "double"),
    ("local-date", "local_date"),
    ("options", "options"),
    (
        "person-name-prohibited-characters",
        "person_name_prohibited_characters",
    ),
    (
        "username-prohibited-characters",
        "username_prohibited_characters",
    ),
    (
        "up-username-not-idn-homograph",
        "username_not_idn_homograph",
    ),
];

/// Keycloak's validator config members and the native ones.
pub(crate) const CONFIG_RENAMES: [(&str, &str); 2] =
    [(KEYCLOAK_ERROR_MESSAGE, ERROR_MESSAGE), (OPTIONS, VALUES)];

/// How native attributes keep their input hints.
pub(crate) const INPUT: &str = "input";
pub(crate) const KIND: &str = "kind";
pub(crate) const TEXT: &str = "text";
/// Keycloak's annotation naming the input type.
pub(crate) const INPUT_TYPE: &str = "inputType";

/// Keycloak's input types and the native input kinds.
pub(crate) const INPUT_KINDS: [(&str, &str); 14] = [
    ("text", "text"),
    ("textarea", "textarea"),
    ("select", "select"),
    ("select-radiobuttons", "select_radio_buttons"),
    ("html5-email", "email"),
    ("html5-tel", "tel"),
    ("html5-url", "url"),
    ("html5-number", "number"),
    ("html5-range", "range"),
    ("html5-datetime-local", "date_time_local"),
    ("html5-date", "date"),
    ("html5-month", "month"),
    ("html5-week", "week"),
    ("html5-time", "time"),
];

/// Keycloak's input annotations and the members of the native input they become.
pub(crate) const INPUT_ANNOTATIONS: [(&str, &str); 4] = [
    ("inputTypePlaceholder", "placeholder"),
    ("inputHelperTextBefore", "helperTextBefore"),
    ("inputHelperTextAfter", "helperTextAfter"),
    ("inputOptionLabels", "optionLabels"),
];

/// The members of a Keycloak attribute the native profile takes as they are.
pub(crate) const NATIVE_ATTRIBUTE_MEMBERS: [&str; 7] = [
    NAME,
    DISPLAY_NAME,
    GROUP,
    MULTIVALUED,
    REQUIRED,
    PERMISSIONS,
    DEFAULT_VALUE,
];

/// Keycloak's unmanaged attribute policies and the native ones; absent means disabled.
pub(crate) const POLICIES: [(&str, &str); 3] = [
    ("ENABLED", "enabled"),
    ("ADMIN_VIEW", "admin_view"),
    ("ADMIN_EDIT", "admin_edit"),
];
