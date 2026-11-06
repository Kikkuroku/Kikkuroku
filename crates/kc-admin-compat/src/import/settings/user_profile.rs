use kc_admin_api::representation::settings::UserProfileRepresentation;
use serde_json::Value;

use super::Unsettled;
use crate::json::{element, elements, member};
use crate::profile::to_native;
use crate::vocabulary::realm_setting::profile;

/// The user profile Keycloak keeps as the configuration of its user profile component
/// (`components`), as the native one; none when the export has no such component and the new
/// realm keeps the native profile.
pub(crate) fn user_profile(
    components: &Value,
) -> Result<Option<UserProfileRepresentation>, Unsettled> {
    let Some(raw) = elements(member(components, profile::COMPONENT)).find_map(|component| {
        element(member(member(component, profile::CONFIG), profile::KEY), 0).as_str()
    }) else {
        return Ok(None);
    };
    let invalid = |reason: String| Unsettled::Invalid {
        setting: profile::KEY,
        value: reason,
    };
    let config: Value = serde_json::from_str(raw).map_err(|err| invalid(err.to_string()))?;
    serde_json::from_value(to_native(&config))
        .map(Some)
        .map_err(|err| invalid(err.to_string()))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn components(config: &Value) -> Value {
        json!({profile::COMPONENT: [{"providerId": "declarative-user-profile",
                                     "config": {profile::KEY: [config.to_string()]}}]})
    }

    #[test]
    fn the_component_s_configuration_is_the_profile() {
        let config = json!({
            "attributes": [
                {"name": "username", "validations": {"length": {"min": "3", "max": "255"}}},
                {"name": "email", "validations": {"email": {}}},
                {"name": "department", "displayName": "Department",
                 "validations": {"length": {"max": "64"}},
                 "permissions": {"view": ["admin", "user"], "edit": ["admin"]}},
            ],
            "unmanagedAttributePolicy": "ADMIN_VIEW",
        });
        let read = user_profile(&components(&config)).unwrap().unwrap();
        let names: Vec<&str> = read
            .attributes
            .iter()
            .map(|attribute| attribute.name.as_str())
            .collect();
        assert_eq!(names, ["username", "email", "department"]);
    }

    #[test]
    fn exports_without_the_component_keep_the_native_profile() {
        assert_eq!(user_profile(&Value::Null), Ok(None));
        assert_eq!(
            user_profile(&json!({"org.keycloak.keys.KeyProvider": []})),
            Ok(None)
        );
    }

    #[test]
    fn unreadable_configurations_are_refused() {
        let broken = json!({profile::COMPONENT: [{"config": {profile::KEY: ["{"]}}]});
        assert!(matches!(
            user_profile(&broken),
            Err(Unsettled::Invalid { .. })
        ));
        let nameless = components(&json!({"attributes": [{"displayName": "No name"}]}));
        assert!(matches!(
            user_profile(&nameless),
            Err(Unsettled::Invalid { .. })
        ));
    }
}
