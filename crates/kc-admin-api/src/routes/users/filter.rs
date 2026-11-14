use kc_model::{Invalid, Rule, Violation};
use kc_storage::{OriginFilter, UserQuery};
use schemars::JsonSchema;
use serde::Deserialize;
use serde::de::{self, Deserializer};

use crate::vocabulary::limit::ATTRIBUTE_FILTERS;
use crate::vocabulary::separator;

/// Why an attribute filter is malformed.
const ATTRIBUTE_FILTER_FORMAT: &str = "expected whitespace-separated name:value pairs";

/// Text filters match case-insensitive substrings, or whole values with `exact`.
#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub(super) struct UserFilter {
    /// Matches username, e-mail, first or last name.
    search: Option<String>,
    username: Option<String>,
    email: Option<String>,
    first_name: Option<String>,
    last_name: Option<String>,
    exact: Option<bool>,
    enabled: Option<bool>,
    email_verified: Option<bool>,
    service_accounts: Option<bool>,
    origin: Option<OriginParam>,
    /// Whitespace-separated `name:value` pairs, at most [`MAX_ATTRIBUTE_FILTERS`].
    q: Option<AttributeFilter>,
}

/// Where users come from.
#[derive(Debug, Clone, Copy, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
enum OriginParam {
    /// Created in the realm: neither imported nor service accounts.
    Local,
    /// Imported from any user federation provider.
    Federated,
}

impl From<OriginParam> for OriginFilter {
    fn from(origin: OriginParam) -> Self {
        match origin {
            OriginParam::Local => Self::Local,
            OriginParam::Federated => Self::Federated,
        }
    }
}

/// Attribute pairs that must all be among the user's attribute values.
#[derive(Debug, Default)]
struct AttributeFilter(Vec<(String, String)>);

impl JsonSchema for AttributeFilter {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        stringify!(AttributeFilter).into()
    }

    fn json_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({
            "type": "string",
            "description": "whitespace-separated name:value pairs that must all match"
        })
    }
}

impl<'de> Deserialize<'de> for AttributeFilter {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        raw.split_whitespace()
            .map(|pair| {
                pair.split_once(separator::ATTRIBUTE)
                    .filter(|(name, value)| !name.is_empty() && !value.is_empty())
                    .map(|(name, value)| (name.to_owned(), value.to_owned()))
                    .ok_or_else(|| {
                        de::Error::custom(
                            Invalid::Malformed {
                                reason: ATTRIBUTE_FILTER_FORMAT.to_owned(),
                            }
                            .text(),
                        )
                    })
            })
            .collect::<Result<Vec<_>, _>>()
            .and_then(|pairs| {
                ATTRIBUTE_FILTERS
                    .check(&pairs.len())
                    .map_err(|broken| {
                        de::Error::custom(
                            Invalid::TooMany {
                                max: broken.limit(),
                            }
                            .text(),
                        )
                    })
                    .map(|()| Self(pairs))
            })
    }
}

impl From<UserFilter> for UserQuery {
    fn from(filter: UserFilter) -> Self {
        Self {
            search: filter.search,
            username: filter.username,
            email: filter.email,
            first_name: filter.first_name,
            last_name: filter.last_name,
            exact: filter.exact.unwrap_or_default(),
            enabled: filter.enabled,
            email_verified: filter.email_verified,
            attributes: filter.q.unwrap_or_default().0,
            include_service_accounts: filter.service_accounts.unwrap_or_default(),
            origin: filter.origin.map(OriginFilter::from),
            ..Self::default()
        }
    }
}
