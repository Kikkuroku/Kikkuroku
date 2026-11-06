use std::collections::BTreeMap;

use kc_admin_api::representation::settings::AcrLevelsRepresentation;
use serde_json::{Map, Number, Value};

use super::Unsettled;
use crate::vocabulary::realm_setting::ACR_LOA_MAP;

/// The realm's `acr` values and their levels, from the attribute Keycloak keeps them in as JSON
/// (`{"silver": 1, "gold": "2"}`: levels as numbers or numeric text, as Keycloak reads them).
/// None when the export maps no value.
pub(crate) fn acr_levels(
    attributes: &BTreeMap<String, String>,
) -> Result<Option<AcrLevelsRepresentation>, Unsettled> {
    let Some(raw) = attributes
        .get(ACR_LOA_MAP)
        .filter(|raw| !raw.trim().is_empty())
    else {
        return Ok(None);
    };
    let invalid = || Unsettled::Invalid {
        setting: ACR_LOA_MAP,
        value: raw.clone(),
    };
    let map: Map<String, Value> = serde_json::from_str(raw).map_err(|_| invalid())?;
    let numeric: Map<String, Value> = map
        .into_iter()
        .map(|(value, level)| level_of(&level).map(|level| (value, Value::Number(level))))
        .collect::<Option<_>>()
        .ok_or_else(invalid)?;
    let representation: AcrLevelsRepresentation =
        serde_json::from_value(serde_json::json!({ "acrLevels": numeric }))
            .map_err(|_| invalid())?;
    Ok(Some(representation).filter(|levels| !levels.acr_levels.is_empty()))
}

fn level_of(level: &Value) -> Option<Number> {
    match level {
        Value::Number(number) => Some(number.clone()),
        Value::String(text) => text.trim().parse::<u32>().ok().map(Number::from),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn levels(raw: &str) -> Result<Option<AcrLevelsRepresentation>, Unsettled> {
        acr_levels(&BTreeMap::from([(ACR_LOA_MAP.to_owned(), raw.to_owned())]))
    }

    #[test]
    fn levels_are_read_as_numbers_or_numeric_text() {
        let read = levels(r#"{"silver": 1, "gold": "2"}"#).unwrap().unwrap();
        assert_eq!(
            serde_json::to_value(read).unwrap(),
            serde_json::json!({"acrLevels": {"gold": 2, "silver": 1}})
        );
    }

    #[test]
    fn empty_maps_map_nothing_and_broken_ones_are_refused() {
        assert_eq!(levels("{}"), Ok(None));
        assert_eq!(levels(" "), Ok(None));
        assert_eq!(acr_levels(&BTreeMap::new()), Ok(None));
        for broken in ["[1]", r#"{"gold": "high"}"#, r#"{"gold": -1}"#, "{"] {
            assert!(levels(broken).is_err(), "{broken}");
        }
    }
}
