//! The pages of flow steps and required actions, as the server reads them from components, and
//! what both are called with.

use kc_authn::component::{ComponentField, ComponentInput, ComponentPage};
use kc_model::{Locale, RealmContext, StringMap};

use crate::bindings::authenticator::kikkuroku::extension::pages::{Field, Input, Page};
use crate::bindings::plugin::kikkuroku::extension::types::CallContext;

pub(crate) fn context(realm: RealmContext) -> CallContext {
    CallContext {
        tenant: realm.tenant_id().to_string(),
        realm: realm.realm_id().to_string(),
    }
}

pub(crate) fn pairs(map: &StringMap) -> Vec<(String, String)> {
    map.iter()
        .map(|(key, value)| (key.clone(), value.clone()))
        .collect()
}

pub(crate) fn locales(locales: &[Locale]) -> Vec<String> {
    locales
        .iter()
        .map(|locale| locale.as_str().to_owned())
        .collect()
}

pub(crate) fn shown(page: Page) -> ComponentPage {
    ComponentPage {
        title: page.title,
        message: page.message,
        error: page.error,
        fields: page.fields.into_iter().map(field).collect(),
        submit: page.submit,
    }
}

fn field(field: Field) -> ComponentField {
    ComponentField {
        name: field.name,
        label: field.label,
        input: match field.input {
            Input::Text => ComponentInput::Text,
            Input::Password => ComponentInput::Password,
            Input::Code => ComponentInput::Code,
            Input::Email => ComponentInput::Email,
            Input::Number => ComponentInput::Number,
            Input::Checkbox => ComponentInput::Checkbox,
            Input::Select(options) => ComponentInput::Select(options),
        },
        required: field.required,
        value: field.value,
    }
}
